package authserver

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func (m *coreMemoryStore) GetRefresh(_ context.Context, token string) (Refresh, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return Refresh{}, ErrUnavailable
	}
	r, ok := m.refresh[token]
	if !ok {
		return Refresh{}, ErrNotFound
	}
	if _, spent := m.spent[token]; spent {
		return Refresh{}, ErrNotFound
	}
	return r, nil
}

func (m *coreMemoryStore) CreateClient(_ context.Context, c Client, created, expires time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return ErrUnavailable
	}
	count := 0
	for key := range m.state {
		if strings.HasPrefix(key, "client:") {
			count++
		}
	}
	if count >= maxDynamicClients {
		return ErrConflict
	}
	raw, _ := json.Marshal(dynamicClient{ID: c.ID, Name: c.Name, RedirectURIs: c.RedirectURIs, SecretHash: c.SecretHash, CreatedUnix: created.Unix(), ExpiresUnix: expires.Unix()})
	m.state["client:"+c.ID] = raw
	return nil
}

func (m *coreMemoryStore) GetClient(_ context.Context, id string) (Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return Client{}, ErrUnavailable
	}
	raw, ok := m.state["client:"+id]
	if !ok {
		return Client{}, ErrNotFound
	}
	var c dynamicClient
	_ = json.Unmarshal(raw, &c)
	return Client{ID: c.ID, Name: c.Name, RedirectURIs: c.RedirectURIs, Dynamic: true, SecretHash: c.SecretHash}, nil
}

func register(t *testing.T, s *Server, body string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, Issuer+RegisterPath, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

const geminiCallback = "https://oauth-redirect.googleusercontent.com/r/example-project"

func TestRegistrationAcceptsOnlyAllowlistedCallbacks(t *testing.T) {
	s, _ := coreServer(t)
	for _, body := range []string{
		`{"redirect_uris":["https://evil.example.com/callback"],"token_endpoint_auth_method":"none"}`,
		`{"redirect_uris":["https://oauth-redirect.googleusercontent.com.evil.example/r/x"],"token_endpoint_auth_method":"none"}`,
		`{"redirect_uris":["http://oauth-redirect.googleusercontent.com/r/x"],"token_endpoint_auth_method":"none"}`,
		`{"redirect_uris":["https://oauth-redirect.googleusercontent.com:8443/r/x"],"token_endpoint_auth_method":"none"}`,
		`{"redirect_uris":[],"token_endpoint_auth_method":"none"}`,
		`{"redirect_uris":["` + geminiCallback + `"],"token_endpoint_auth_method":"private_key_jwt"}`,
		`{"redirect_uris":["` + geminiCallback + `"],"grant_types":["client_credentials"]}`,
		`{"redirect_uris":["` + geminiCallback + `"],"response_types":["token"]}`,
		`{"redirect_uris":["` + geminiCallback + `"],"redirect_uris":["https://evil.example.com/cb"]}`,
	} {
		if w, out := register(t, s, body); w.Code != http.StatusBadRequest || out["client_id"] != nil {
			t.Fatal("unsafe registration accepted", body, w.Code, w.Body.String())
		}
	}
	w, out := register(t, s, `{"redirect_uris":["https://agent.meta.ai/api/hatch/oauth/callback"],"token_endpoint_auth_method":"none","client_name":"Muse"}`)
	if w.Code != http.StatusCreated || !strings.HasPrefix(out["client_id"].(string), dynamicClientPrefix) || out["client_secret"] != nil {
		t.Fatal("Muse public registration rejected", w.Code, w.Body.String())
	}
	s.config.DCRRedirectHosts = []string{"grok.com"}
	if w, _ := register(t, s, `{"redirect_uris":["https://grok.com/connectors/oauth/callback"],"token_endpoint_auth_method":"none"}`); w.Code != http.StatusCreated {
		t.Fatal("operator-added callback host rejected", w.Code, w.Body.String())
	}
	if w, _ := register(t, s, `{"redirect_uris":["http://localhost:7777/callback"],"token_endpoint_auth_method":"none"}`); w.Code != http.StatusCreated {
		t.Fatal("native loopback registration rejected", w.Code, w.Body.String())
	}
}

func TestRegisteredConfidentialClientCompletesFlowAndRevokes(t *testing.T) {
	s, _ := coreServer(t)
	w, out := register(t, s, `{"redirect_uris":["`+geminiCallback+`"],"client_name":"Gemini"}`)
	if w.Code != http.StatusCreated || out["token_endpoint_auth_method"] != "client_secret_basic" || out["client_secret"] == nil {
		t.Fatal("confidential registration failed", w.Code, w.Body.String())
	}
	id, secret := out["client_id"].(string), out["client_secret"].(string)
	client, err := s.resolveClient(context.Background(), id)
	if err != nil || client.Name != "Gemini" || client.SecretHash == "" || client.SecretHash == secret {
		t.Fatal("registered client not stored as a hashed confidential client", client, err)
	}
	verifier := strings.Repeat("g", 64)
	digest := sha256.Sum256([]byte(verifier))
	a := AuthorizationRequest{ClientID: id, ClientName: client.Name, RedirectURI: geminiCallback, Resource: testResourceURL, State: "gemini-state", Challenge: b64(digest[:]), Scopes: []string{ScopeRead}}
	redirect, err := s.ApproveAuthorization(context.Background(), a, s.config.OwnerSubject, a.Scopes)
	if err != nil || !strings.HasPrefix(redirect, geminiCallback+"?") {
		t.Fatal("approval failed", redirect, err)
	}
	u, _ := url.Parse(redirect)
	p := url.Values{"grant_type": {"authorization_code"}, "resource": {testResourceURL}, "redirect_uri": {geminiCallback}, "code": {u.Query().Get("code")}, "code_verifier": {verifier}}
	exchange := func(p url.Values, basic string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, Issuer+"/oauth/token", strings.NewReader(p.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if basic != "" {
			r.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(basic)))
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	public := url.Values{}
	for k, v := range p {
		public[k] = v
	}
	public.Set("client_id", id)
	if w := exchange(public, ""); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_client") {
		t.Fatal("confidential client exchanged without its secret", w.Code, w.Body.String())
	}
	if w := exchange(p, url.QueryEscape(id)+":wrong-secret"); w.Code != http.StatusUnauthorized {
		t.Fatal("wrong secret accepted", w.Code, w.Body.String())
	}
	w = exchange(p, url.QueryEscape(id)+":"+url.QueryEscape(secret))
	if w.Code != http.StatusOK {
		t.Fatal("basic-authenticated exchange failed", w.Code, w.Body.String())
	}
	tokens := coreTokenValues(t, w)
	claims := coreClaims(t, tokens["access_token"].(string))
	if claims.ClientID != id || claims.Audience != testResourceURL {
		t.Fatal("wrong token binding", claims)
	}
	post := url.Values{"grant_type": {"refresh_token"}, "resource": {testResourceURL}, "client_id": {id}, "client_secret": {secret}, "refresh_token": {tokens["refresh_token"].(string)}}
	w = exchange(post, "")
	if w.Code != http.StatusOK {
		t.Fatal("post-authenticated refresh failed", w.Code, w.Body.String())
	}
	refreshed := coreTokenValues(t, w)
	revoke := url.Values{"token": {refreshed["refresh_token"].(string)}, "token_type_hint": {"refresh_token"}}
	r := httptest.NewRequest(http.MethodPost, Issuer+RevokePath, strings.NewReader(revoke.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(id)+":"+url.QueryEscape(secret))))
	rw := httptest.NewRecorder()
	s.Handler().ServeHTTP(rw, r)
	if rw.Code != http.StatusOK {
		t.Fatal("revocation failed", rw.Code, rw.Body.String())
	}
	if err := s.GrantActive(context.Background(), claims.GrantID, id, claims.Subject, []string{ScopeRead}); err == nil {
		t.Fatal("revoked grant still active")
	}
}

func TestPublicClientRevokesWithAccessTokenAndCannotPresentSecret(t *testing.T) {
	s, _ := coreServer(t)
	p, _ := coreCode(t, s)
	withSecret := url.Values{}
	for k, v := range p {
		withSecret[k] = v
	}
	withSecret.Set("client_secret", "unexpected")
	if w := coreToken(s, withSecret); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_client") {
		t.Fatal("public client accepted with a secret", w.Code, w.Body.String())
	}
	w := coreToken(s, p)
	if w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body.String())
	}
	tokens := coreTokenValues(t, w)
	claims := coreClaims(t, tokens["access_token"].(string))
	revoke := func(token, clientID string) int {
		body := url.Values{"token": {token}, "client_id": {clientID}}
		r := httptest.NewRequest(http.MethodPost, Issuer+RevokePath, strings.NewReader(body.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w.Code
	}
	if code := revoke("unknown-token", claims.ClientID); code != http.StatusOK {
		t.Fatal("unknown token revocation must succeed silently", code)
	}
	if code := revoke(tokens["access_token"].(string), ChatGPTClientID); code != http.StatusBadRequest {
		// ChatGPT's identity is not fetched here, so it resolves as a pinned client;
		// either way another client's token must not revoke this grant.
		if err := s.GrantActive(context.Background(), claims.GrantID, claims.ClientID, claims.Subject, []string{ScopeRead}); err != nil {
			t.Fatal("another client revoked this grant", err)
		}
	}
	if code := revoke(tokens["access_token"].(string), claims.ClientID); code != http.StatusOK {
		t.Fatal("access token revocation failed", code)
	}
	if err := s.GrantActive(context.Background(), claims.GrantID, claims.ClientID, claims.Subject, []string{ScopeRead}); err == nil {
		t.Fatal("grant survived access-token revocation")
	}
	refresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {claims.ClientID}, "resource": {testResourceURL}, "refresh_token": {tokens["refresh_token"].(string)}}
	if w := coreToken(s, refresh); w.Code != http.StatusBadRequest {
		t.Fatal("revoked grant refreshed", w.Code)
	}
}

func TestAuthorizationRequiresAnExactResourceURL(t *testing.T) {
	s, _ := coreServer(t)
	a, _ := coreAuthorization(s)
	authorize := func(resource string) *httptest.ResponseRecorder {
		p := url.Values{"client_id": {a.ClientID}, "redirect_uri": {a.RedirectURI}, "response_type": {"code"}, "resource": {resource}, "state": {"s"}, "code_challenge": {a.Challenge}, "code_challenge_method": {"S256"}}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, Issuer+"/oauth/authorize?"+p.Encode(), nil))
		return w
	}
	for _, resource := range []string{testResourceURL + "/", "", "http://mcp.example.com/mcp", "https://mcp.example.com", "https://mcp.example.com/mcp?key=1", "https://MCP.example.com/mcp", "https://127.0.0.1/mcp", "https://mcp.example.com:8443/mcp"} {
		w := authorize(resource)
		location, _ := url.Parse(w.Header().Get("Location"))
		if w.Code != http.StatusSeeOther || location.Query().Get("error") != "invalid_target" {
			t.Fatal("malformed resource accepted", resource, w.Code, w.Header())
		}
	}
	// A well-formed server keymaster has not seen goes to the owner instead:
	// see TestBrowserApprovingANewServerAddsIt.
	// Approval adds a server only for a request authorize marked as new.
	a.Resource = "https://evil.example.com/mcp"
	if _, err := s.ApproveAuthorization(context.Background(), a, s.config.OwnerSubject, a.Scopes); err == nil {
		t.Fatal("approval added a server the authorization request did not mark as new")
	}
	if _, err := s.store.GetResource(context.Background(), a.Resource); !errors.Is(err, ErrNotFound) {
		t.Fatal("unapproved server registered", err)
	}
}
