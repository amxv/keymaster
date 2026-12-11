package authserver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"
)

const newServerURL = "https://new-tools.example.com/mcp"

// A server keymaster has never seen needs no configuration change: the owner's
// approval on the consent page adds it, and removing it revokes its grants.
func TestBrowserApprovingANewServerAddsIt(t *testing.T) {
	h := newBrowserHarness(t)
	h.enroll()
	ctx := context.Background()

	id, _ := h.authorizeAt(newServerURL, "")
	page := h.get("/oauth/consent?request=" + id)
	if page.Code != 200 || !strings.Contains(page.Body.String(), "New server") || !strings.Contains(page.Body.String(), newServerURL) || !strings.Contains(page.Body.String(), "new-tools.example.com") {
		t.Fatal("consent does not say the server is new", page.Code, page.Body.String())
	}
	if response := h.form("/oauth/consent", url.Values{"request": {id}, "decision": {"deny"}}); clientRedirect(response) == "" {
		t.Fatal("denial failed", response.Code)
	}
	if _, err := h.store.GetResource(ctx, newServerURL); !errors.Is(err, ErrNotFound) {
		t.Fatal("denied server was added", err)
	}

	id, verifier := h.authorizeAt(newServerURL, "")
	response := h.form("/oauth/consent", url.Values{"request": {id}, "decision": {"approve"}, "scope": {"mcp"}})
	callback, err := url.Parse(clientRedirect(response))
	if err != nil || callback.Query().Get("code") == "" {
		t.Fatal("approval failed", response.Code, response.Body.String())
	}
	added, err := h.store.GetResource(ctx, newServerURL)
	if err != nil || added.Name != "new-tools.example.com" || strings.Join(added.Scopes, " ") != "mcp" || added.CreatedUnix != h.now.Unix() {
		t.Fatal("approved server not added", added, err)
	}
	c := h.browser.server.config.Clients[0]
	params := url.Values{"grant_type": {"authorization_code"}, "client_id": {c.ID}, "resource": {newServerURL}, "redirect_uri": {c.RedirectURIs[0]}, "code": {callback.Query().Get("code")}, "code_verifier": {verifier}}
	response = h.request("POST", "/oauth/token", params.Encode(), "application/x-www-form-urlencoded", "")
	if response.Code != 200 {
		t.Fatal(response.Code, response.Body.String())
	}
	var result struct {
		Access string `json:"access_token"`
	}
	_ = json.Unmarshal(response.Body.Bytes(), &result)
	payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(result.Access, ".")[1])
	var claims accessClaims
	_ = json.Unmarshal(payload, &claims)
	if claims.Audience != newServerURL || claims.Scope != "mcp" {
		t.Fatal("token not bound to the new server", claims)
	}

	// The next assistant sees an ordinary request for a known server.
	id, _ = h.authorizeAt(newServerURL, "")
	if page = h.get("/oauth/consent?request=" + id); page.Code != 200 || strings.Contains(page.Body.String(), "New server") {
		t.Fatal("known server still shown as new")
	}

	grants := h.get("/oauth/grants")
	if grants.Code != 200 || !strings.Contains(grants.Body.String(), "Remove server") || !strings.Contains(grants.Body.String(), newServerURL) {
		t.Fatal("connections page does not offer to remove the server")
	}
	if response = h.form("/oauth/grants", url.Values{"server": {newServerURL}}); response.Code != 303 {
		t.Fatal(response.Code, response.Body.String())
	}
	if _, err := h.store.GetResource(ctx, newServerURL); !errors.Is(err, ErrNotFound) {
		t.Fatal("removed server still registered", err)
	}
	if err := h.browser.server.GrantActive(ctx, claims.GrantID, c.ID, claims.Subject, []string{"mcp"}); !errors.Is(err, ErrNotFound) {
		t.Fatal("grant for a removed server still active", err)
	}
	response = h.request("POST", "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {c.ID}, "resource": {newServerURL}, "refresh_token": {"x"}}.Encode(), "application/x-www-form-urlencoded", "")
	if response.Code != 400 || !strings.Contains(response.Body.String(), "invalid_target") {
		t.Fatal("token endpoint still serves a removed server", response.Code, response.Body.String())
	}
}

// A new server's scopes are the ones its first client asked for.
func TestNewServerScopesComeFromTheRequest(t *testing.T) {
	for _, test := range []struct {
		scope string
		want  string
		ok    bool
	}{{"", "mcp", true}, {"mcp", "mcp", true}, {"files.read files.write", "files.read files.write", true}, {"a b", "", true}, {"mcp mcp", "", false}, {"bad scope!", "", false}, {" mcp", "", false}} {
		r, err := newResource(newServerURL, test.scope, time.Unix(1800000000, 0))
		if (err == nil) != test.ok || (test.want != "" && strings.Join(r.Scopes, " ") != test.want) {
			t.Errorf("scope %q: %v %v", test.scope, r.Scopes, err)
		}
	}
}
