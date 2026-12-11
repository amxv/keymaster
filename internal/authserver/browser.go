package authserver

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

// Browser implements the single-owner UI. Authorization requests are immutable
// server-side records; URL or form fields can never replace client/redirect/PKCE.
type Browser struct {
	server   *Server
	passkeys *webauthn.WebAuthn
}
type pendingConsent struct {
	Version     int                  `json:"version"`
	ExpiresUnix int64                `json:"expires_unix"`
	Request     AuthorizationRequest `json:"request"`
}
type browserPage struct {
	Title, Page, CSRF, RequestID string
	Bootstrap                    bool
	Authenticated                bool
	Request                      AuthorizationRequest
	Servers                      []serverView
	Credentials                  int
}

// serverView is one protected resource and the owner's grants for it.
type serverView struct {
	Name, URL  string
	Registered bool
	Grants     []Grant
}

func NewBrowser(server *Server) (*Browser, error) {
	passkeys, err := newPasskeys(server.config)
	if err != nil {
		return nil, err
	}
	return &Browser{server: server, passkeys: passkeys}, nil
}
func browserHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
	w.Header().Set("Permissions-Policy", "publickey-credentials-get=(self), publickey-credentials-create=(self)")
}
func browserError(w http.ResponseWriter, status int, message string) {
	browserHeaders(w)
	http.Error(w, message, status)
}
func browserWriteJSON(w http.ResponseWriter, value any) {
	browserHeaders(w)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}
func browserJSON(w http.ResponseWriter, r *http.Request, out any) bool {
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		browserError(w, 415, "Expected JSON.")
		return false
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		browserError(w, 413, "Request too large.")
		return false
	}
	if err = strictJSON(raw, out); err != nil {
		browserError(w, 400, "Invalid JSON request.")
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(out) != nil {
		browserError(w, 400, "Invalid JSON request.")
		return false
	}
	return true
}
func (b *Browser) rate(w http.ResponseWriter, r *http.Request, bucket string, limit int, window time.Duration) bool {
	allowed, err := b.server.store.Allow(r.Context(), "browser:"+bucket, limit, window)
	if err != nil {
		browserError(w, 503, "Authentication state unavailable.")
		return false
	}
	if !allowed {
		w.Header().Set("Retry-After", "60")
		browserError(w, 429, "Too many requests. Please try again later.")
		return false
	}
	return true
}
func (b *Browser) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		browserHeaders(w)
		// No proxy header can relax the canonical issuer or relying party.
		if !b.server.config.MatchRequest(r) {
			browserError(w, 400, "Invalid host.")
			return
		}
		if serveAsset(w, r) {
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			browserError(w, 405, "Method not allowed.")
			return
		}
		if r.Method == http.MethodPost && !browserOrigin(r, b.server.config.Issuer) {
			browserError(w, 403, "Invalid browser origin.")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		switch {
		case r.URL.Path == "/oauth/login" && r.Method == http.MethodGet:
			b.loginPage(w, r)
		case r.URL.Path == "/oauth/consent":
			b.consent(w, r)
		case r.URL.Path == "/oauth/grants":
			b.grants(w, r)
		case r.URL.Path == "/oauth/logout" && r.Method == http.MethodPost:
			b.logout(w, r)
		case r.URL.Path == "/oauth/passkeys/register/begin" && r.Method == http.MethodPost:
			b.passkeyBegin(w, r, true)
		case r.URL.Path == "/oauth/passkeys/register/finish" && r.Method == http.MethodPost:
			b.passkeyFinish(w, r, true)
		case r.URL.Path == "/oauth/passkeys/login/begin" && r.Method == http.MethodPost:
			b.passkeyBegin(w, r, false)
		case r.URL.Path == "/oauth/passkeys/login/finish" && r.Method == http.MethodPost:
			b.passkeyFinish(w, r, false)
		default:
			browserError(w, 404, "Not found.")
		}
	})
}
func (b *Browser) render(w http.ResponseWriter, page browserPage) {
	browserHeaders(w)
	// These pages contain same-origin HTML forms for consent, revocation, or
	// logout. Referrer-Policy: no-referrer makes some browsers submit those
	// forms with Origin: null, which correctly fails our strict origin check.
	// Same-origin retains referrer privacy across sites without interfering
	// with the exact Origin and CSRF validation on every browser POST.
	w.Header().Set("Referrer-Policy", "same-origin")
	// Browsers may apply form-action to the entire POST redirect chain. Permit
	// only the already-validated client's exact callback origin here: its HTTPS
	// origin, or a native client's loopback origin including its login-time port.
	if page.Page == "consent" {
		callback, err := url.Parse(page.Request.RedirectURI)
		if err != nil || !validCallback(page.Request.RedirectURI) {
			browserError(w, 500, "Invalid consent destination.")
			return
		}
		policy := w.Header().Get("Content-Security-Policy")
		w.Header().Set("Content-Security-Policy", strings.Replace(policy, "form-action 'self'", "form-action 'self' "+callback.Scheme+"://"+callback.Host, 1))
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	var body bytes.Buffer
	if err := browserTemplate.Execute(&body, page); err != nil {
		browserError(w, 500, "Unable to render page.")
		return
	}
	_, _ = w.Write(body.Bytes())
}
func (b *Browser) loginPage(w http.ResponseWriter, r *http.Request) {
	_, session, err := b.ensureSession(w, r)
	if err != nil {
		browserStateError(w, err)
		return
	}
	b.renderLogin(w, r, session)
}
func (b *Browser) renderLogin(w http.ResponseWriter, r *http.Request, session *browserSession) {
	_, owner, err := b.loadOwner(r)
	if err != nil && !errors.Is(err, ErrNotFound) {
		browserError(w, 503, "Authentication state unavailable.")
		return
	}
	page := browserPage{Title: "Owner sign-in", Page: "login", CSRF: session.CSRF, Bootstrap: owner == nil, Authenticated: session.Subject != ""}
	// Name the waiting assistant and server, so the owner knows why they are signing in.
	if session.PendingID != "" {
		if pending, err := b.pending(r, session.PendingID, session, false); err == nil {
			page.Request = pending.Request
		}
	}
	b.render(w, page)
}
func (b *Browser) BeginAuthorization(w http.ResponseWriter, r *http.Request, request AuthorizationRequest) {
	browserHeaders(w)
	token, session, err := b.ensureSession(w, r)
	if err != nil {
		browserStateError(w, err)
		return
	}
	if !b.rate(w, r, "authorize:"+token, authorizationSessionLimit, time.Minute) {
		return
	}
	id, err := browserRandom()
	if err != nil {
		browserError(w, 503, "Unable to begin authorization.")
		return
	}
	pending := pendingConsent{Version: 1, ExpiresUnix: b.server.now().Add(consentLifetime).Unix(), Request: request}
	raw, _ := json.Marshal(pending)
	if err = b.server.store.Put(r.Context(), "consent", id, raw, consentLifetime); err != nil {
		browserError(w, 503, "Authentication state unavailable.")
		return
	}
	session.PendingID = id
	if err = b.updateSession(r.Context(), token, session); err != nil {
		browserError(w, 503, "Authentication state changed. Start again.")
		return
	}
	if session.Subject == "" {
		// A hosted client can follow redirects before opening the final URL in
		// the owner's browser. A bare /oauth/login redirect loses the request
		// when that browser does not share the client's cookie jar. Keep the
		// validated authorization URL as the entrypoint so the actual browser
		// creates its own session-bound pending consent. Reuse this session:
		// calling loginPage would create a second cookie on a cookie-less GET.
		b.renderLogin(w, r, session)
		return
	}
	http.Redirect(w, r, "/oauth/consent?request="+id, http.StatusSeeOther)
}
func (b *Browser) pending(r *http.Request, id string, session *browserSession, consume bool) (*pendingConsent, error) {
	if !validBrowserToken(id) || !equalSecret(id, session.PendingID) {
		return nil, ErrNotFound
	}
	var raw []byte
	var err error
	if consume {
		raw, err = b.server.store.Consume(r.Context(), "consent", id)
	} else {
		raw, err = b.server.store.Get(r.Context(), "consent", id)
	}
	if err != nil {
		return nil, err
	}
	var pending pendingConsent
	if json.Unmarshal(raw, &pending) != nil || pending.Version != 1 || b.server.now().Unix() >= pending.ExpiresUnix {
		return nil, ErrNotFound
	}
	return &pending, nil
}
func (b *Browser) consent(w http.ResponseWriter, r *http.Request) {
	token, session, ok := b.requireSession(w, r, true)
	if !ok {
		return
	}
	id := r.URL.Query().Get("request")
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			browserError(w, 400, "Invalid consent form.")
			return
		}
		if !b.csrf(w, r, session, r.PostForm.Get("csrf")) {
			return
		}
		if len(r.PostForm["csrf"]) != 1 || len(r.PostForm["request"]) != 1 || len(r.PostForm["decision"]) != 1 {
			browserError(w, 400, "Invalid consent form.")
			return
		}
		id = r.PostForm.Get("request")
	}
	pending, err := b.pending(r, id, session, false)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			browserError(w, 400, "Consent request expired or superseded. Start again from your client.")
		} else {
			browserError(w, 503, "Authentication state unavailable.")
		}
		return
	}
	if r.Method == http.MethodGet {
		b.render(w, browserPage{Title: "Approve access", Page: "consent", CSRF: session.CSRF, RequestID: id, Request: pending.Request, Authenticated: true})
		return
	}
	decision := r.PostForm.Get("decision")
	if decision != "approve" && decision != "deny" {
		browserError(w, 400, "Choose approve or deny.")
		return
	}
	approved := r.PostForm["scope"]
	if decision == "approve" {
		resource, _, err := b.server.requestResource(r.Context(), pending.Request)
		if errors.Is(err, ErrUnavailable) {
			browserError(w, 503, "Authentication state unavailable.")
			return
		}
		if err == nil {
			approved, err = canonicalScopes(resource, approved)
		}
		if err != nil || !scopeSubset(approved, pending.Request.Scopes) {
			browserError(w, 400, "Select at least one requested permission, or deny access.")
			return
		}
	}
	// Consume before issuing a grant/code. Repeated submissions cannot issue twice.
	pending, err = b.pending(r, id, session, true)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			browserError(w, 400, "Consent request already used or expired.")
		} else {
			browserError(w, 503, "Authentication state unavailable.")
		}
		return
	}
	session.PendingID = ""
	if err = b.updateSession(r.Context(), token, session); err != nil {
		browserError(w, 503, "Authentication state changed. Start again.")
		return
	}
	next := b.server.DenyAuthorization(pending.Request)
	if decision == "approve" {
		next, err = b.server.ApproveAuthorization(r.Context(), pending.Request, session.Subject, approved)
		if err != nil {
			browserError(w, 503, "Unable to approve authorization. Start again.")
			return
		}
	}
	continueToClient(w, next)
}
func (b *Browser) grants(w http.ResponseWriter, r *http.Request) {
	_, session, ok := b.requireSession(w, r, true)
	if !ok {
		return
	}
	if r.Method == http.MethodPost {
		if r.ParseForm() != nil || len(r.PostForm["csrf"]) != 1 || len(r.PostForm["grant"])+len(r.PostForm["server"]) != 1 {
			browserError(w, 400, "Invalid revocation request.")
			return
		}
		if !b.csrf(w, r, session, r.PostForm.Get("csrf")) {
			return
		}
		if r.PostForm.Has("server") {
			err := b.server.RemoveResource(r.Context(), r.PostForm.Get("server"))
			if err != nil && !errors.Is(err, ErrNotFound) {
				browserError(w, 503, "Unable to remove server.")
				return
			}
			http.Redirect(w, r, "/oauth/grants", http.StatusSeeOther)
			return
		}
		grant, err := b.server.store.GetGrant(r.Context(), r.PostForm.Get("grant"))
		if err != nil || grant.Subject != session.Subject {
			if err != nil && !errors.Is(err, ErrNotFound) {
				browserError(w, 503, "Authentication state unavailable.")
			} else {
				browserError(w, 400, "Grant not found.")
			}
			return
		}
		if err = b.server.store.RevokeGrant(r.Context(), grant.ID); err != nil {
			browserError(w, 503, "Unable to revoke grant.")
			return
		}
		http.Redirect(w, r, "/oauth/grants", http.StatusSeeOther)
		return
	}
	grants, err := b.server.store.ListGrants(r.Context())
	if err != nil {
		browserError(w, 503, "Unable to load grants.")
		return
	}
	_, owner, err := b.loadOwner(r)
	if err != nil {
		browserError(w, 503, "Authentication state unavailable.")
		return
	}
	resources, err := b.server.store.ListResources(r.Context())
	if err != nil {
		browserError(w, 503, "Unable to load servers.")
		return
	}
	sort.Slice(grants, func(i, j int) bool { return grants[i].CreatedUnix > grants[j].CreatedUnix })
	// Every approved server is listed in the order it was added, followed by
	// any server a grant still names after the server was removed.
	servers := make([]serverView, 0, len(resources))
	index := map[string]int{}
	for _, resource := range resources {
		index[resource.URL] = len(servers)
		servers = append(servers, serverView{Name: resource.Name, URL: resource.URL, Registered: true})
	}
	for _, grant := range grants {
		if grant.Subject != session.Subject {
			continue
		}
		i, ok := index[grant.Resource]
		if !ok {
			i = len(servers)
			index[grant.Resource] = i
			servers = append(servers, serverView{Name: grant.Resource, URL: grant.Resource})
		}
		servers[i].Grants = append(servers[i].Grants, grant)
	}
	b.render(w, browserPage{Title: "Connections", Page: "grants", CSRF: session.CSRF, Servers: servers, Credentials: len(owner.Credentials), Authenticated: true})
}
func (b *Browser) logout(w http.ResponseWriter, r *http.Request) {
	token, session, ok := b.requireSession(w, r, false)
	if !ok {
		return
	}
	if r.ParseForm() != nil || len(r.PostForm["csrf"]) != 1 {
		browserError(w, 400, "Invalid logout request.")
		return
	}
	if !b.csrf(w, r, session, r.PostForm.Get("csrf")) {
		return
	}
	if err := b.server.store.Delete(r.Context(), "session", token); err != nil {
		browserError(w, 503, "Unable to end session. Try again.")
		return
	}
	clearBrowserCookie(w)
	http.Redirect(w, r, "/oauth/login", http.StatusSeeOther)
}

// The pages, styles, script, icon and fonts are embedded so the binary serves
// everything itself; the pages load nothing from another origin.
//
//go:embed assets/page.html assets/app.css assets/app.js assets/icon.svg assets/fonts/*.woff2
var browserAssets embed.FS

var (
	browserTemplate = template.Must(template.New("page.html").Funcs(template.FuncMap{
		"join":     strings.Join,
		"loopback": isLoopbackCallback,
		"date":     func(unix int64) string { return time.Unix(unix, 0).UTC().Format("Jan 2, 2006") },
	}).ParseFS(browserAssets, "assets/page.html"))
	browserCSS = mustBrowserAsset("assets/app.css")
	browserJS  = mustBrowserAsset("assets/app.js")
)

func mustBrowserAsset(name string) string {
	data, err := browserAssets.ReadFile(name)
	if err != nil {
		panic(err)
	}
	return string(data)
}

// serveAsset answers the fixed set of embedded asset paths. Fonts never change
// for a given name, so they are cached for a year; the rest for five minutes.
func serveAsset(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, "/oauth/assets/") {
		return false
	}
	name := strings.TrimPrefix(r.URL.Path, "/oauth/assets/")
	types := map[string]string{"app.css": "text/css; charset=utf-8", "app.js": "text/javascript; charset=utf-8", "icon.svg": "image/svg+xml"}
	contentType, ok := types[name]
	cache := "public, max-age=300"
	if !ok && strings.HasPrefix(name, "fonts/") && strings.HasSuffix(name, ".woff2") && !strings.Contains(strings.TrimPrefix(name, "fonts/"), "/") {
		contentType, ok, cache = "font/woff2", true, "public, max-age=31536000, immutable"
	}
	if !ok {
		return false
	}
	data, err := browserAssets.ReadFile("assets/" + name)
	if err != nil {
		return false
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", cache)
	_, _ = w.Write(data)
	return true
}

// continueToClient ends a consent form submission on this origin, then sends
// the browser to the client's callback with a Refresh navigation. Browsers
// apply the consent page's CSP form-action to every redirect that follows a
// form POST, so a 303 straight to a callback that itself redirects elsewhere
// (Google's account-linking callback does) is cancelled mid-chain and the
// client never receives the code.
func continueToClient(w http.ResponseWriter, target string) {
	escaped := template.HTMLEscapeString(target)
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	h.Set("Refresh", "0;url="+target)
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, `<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=`+escaped+`"><title>Returning to your assistant</title><p>Returning to your assistant. <a href="`+escaped+`">Continue</a></p>`)
}
