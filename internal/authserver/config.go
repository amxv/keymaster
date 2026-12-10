// Package authserver implements keymaster's single-owner OAuth 2.1
// authorization server. It issues short-lived ES256 access tokens for an
// explicit list of MCP resource servers and keeps all durable authorization
// state in one Redis namespace.
package authserver

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode"
)

const (
	MetadataPath = "/.well-known/oauth-authorization-server"
	JWKSPath     = "/oauth/jwks.json"
	RegisterPath = "/oauth/register"
	RevokePath   = "/oauth/revoke"
	// AccessTTL is the fixed access-token lifetime. Resource servers verify
	// tokens offline, so revoking a grant stops refreshes immediately and any
	// access token already issued for it expires within this window. One hour
	// keeps Claude Code from refreshing on nearly every start.
	AccessTTL = time.Hour
	CodeTTL   = 5 * time.Minute
	GrantTTL  = 30 * 24 * time.Hour
	// RefreshReuseGrace lets clients that share one stored refresh token, such
	// as parallel CLI processes, refresh at the same moment without the second
	// request counting as replay. It runs from the token's first use and is never
	// extended; reuse after it revokes the grant.
	RefreshReuseGrace = 60 * time.Second

	maxResources      = 64
	maxResourceScopes = 8
	// DefaultScope is the scope a resource gets when its entry lists none.
	DefaultScope = "mcp"
)

// Resource is one protected MCP server. URL is its exact canonical resource
// identifier (RFC 8707), which becomes the only audience of its access tokens.
type Resource struct {
	URL    string   `json:"resource"`
	Name   string   `json:"name"`
	Scopes []string `json:"scopes,omitempty"`
}

// Config binds a deployment to one explicitly trusted public HTTPS origin.
// No origin is inferred from requests, proxy headers, or Vercel preview variables.
// HTTPClient is a trusted test seam; production uses a public-address-only client.
type Config struct {
	Issuer              string
	OwnerSubject        string
	SigningKeyPEM       string
	SigningKeyID        string
	VerificationKeysPEM map[string]string
	BootstrapTokenHash  string
	Resources           []Resource
	// Clients are operator-predefined public clients, for assistants that ask
	// for a client ID instead of using a metadata document or registration.
	Clients []Client
	// DCRRedirectHosts extends the built-in HTTPS callback hosts accepted by
	// dynamic client registration. Loopback callbacks are always accepted.
	DCRRedirectHosts []string
	HTTPClient       *http.Client
}

func ConfigFromEnv() (Config, error) {
	c := Config{
		Issuer:             os.Getenv("KEYMASTER_ISSUER"),
		OwnerSubject:       os.Getenv("KEYMASTER_OWNER_SUBJECT"),
		SigningKeyPEM:      os.Getenv("KEYMASTER_SIGNING_KEY_PEM"),
		SigningKeyID:       os.Getenv("KEYMASTER_SIGNING_KEY_ID"),
		BootstrapTokenHash: os.Getenv("KEYMASTER_BOOTSTRAP_TOKEN_HASH"),
	}
	value := os.Getenv("KEYMASTER_RESOURCES_JSON")
	if len(value) > 65536 || strictJSON([]byte(value), &c.Resources) != nil {
		return Config{}, errors.New("KEYMASTER_RESOURCES_JSON must be a JSON array of {resource, name, scopes}")
	}
	if value := os.Getenv("KEYMASTER_CLIENTS_JSON"); value != "" {
		if len(value) > 32768 || strictJSON([]byte(value), &c.Clients) != nil {
			return Config{}, errors.New("invalid KEYMASTER_CLIENTS_JSON")
		}
	}
	if value := os.Getenv("KEYMASTER_VERIFICATION_KEYS_JSON"); value != "" {
		if len(value) > 32768 || strictJSON([]byte(value), &c.VerificationKeysPEM) != nil {
			return Config{}, errors.New("invalid KEYMASTER_VERIFICATION_KEYS_JSON")
		}
	}
	for _, host := range strings.Split(os.Getenv("KEYMASTER_DCR_REDIRECT_HOSTS"), ",") {
		if host = strings.TrimSpace(host); host != "" {
			c.DCRRedirectHosts = append(c.DCRRedirectHosts, host)
		}
	}
	if err := c.validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

func (c *Config) validate() error {
	if _, err := issuerHost(c.Issuer); err != nil {
		return err
	}
	if !boundedText(c.OwnerSubject, 512) || strings.Contains(c.OwnerSubject, ",") {
		return errors.New("KEYMASTER_OWNER_SUBJECT must be one explicit owner subject")
	}
	if !boundedText(c.SigningKeyID, 128) || len(c.SigningKeyPEM) > 16384 || c.SigningKeyPEM == "" {
		return errors.New("a durable signing private key and key ID are required")
	}
	if len(c.VerificationKeysPEM) > 4 {
		return errors.New("at most four retiring verification keys are supported")
	}
	for id, value := range c.VerificationKeysPEM {
		if !boundedText(id, 128) || id == c.SigningKeyID || value == "" || len(value) > 16384 {
			return errors.New("invalid or duplicate retiring signing key")
		}
	}
	if c.BootstrapTokenHash != "" {
		value, err := hex.DecodeString(c.BootstrapTokenHash)
		if err != nil || len(value) != 32 || c.BootstrapTokenHash != strings.ToLower(c.BootstrapTokenHash) {
			return errors.New("bootstrap token hash must be a lowercase SHA-256 digest")
		}
	}
	if len(c.Resources) == 0 || len(c.Resources) > maxResources {
		return fmt.Errorf("between 1 and %d protected resources are required", maxResources)
	}
	seenResource := map[string]bool{}
	for i := range c.Resources {
		r := &c.Resources[i]
		if len(r.Scopes) == 0 {
			r.Scopes = []string{DefaultScope}
		}
		if !validResourceURL(r.URL) || seenResource[r.URL] || !boundedText(r.Name, 128) || len(r.Scopes) > maxResourceScopes {
			return fmt.Errorf("invalid or duplicate protected resource %q", r.URL)
		}
		seenResource[r.URL] = true
		seenScope := map[string]bool{}
		for _, scope := range r.Scopes {
			if !validScopeName(scope) || seenScope[scope] {
				return fmt.Errorf("invalid or duplicate scope for resource %q", r.URL)
			}
			seenScope[scope] = true
		}
	}
	if len(c.Clients) > 16 {
		return errors.New("at most 16 predefined OAuth clients are supported")
	}
	seen := map[string]bool{}
	for _, client := range c.Clients {
		if err := client.validate(); err != nil {
			return err
		}
		if seen[client.ID] || reservedClientID(client.ID) || strings.HasPrefix(client.ID, dynamicClientPrefix) {
			return errors.New("duplicate or reserved OAuth client ID")
		}
		seen[client.ID] = true
	}
	if len(c.DCRRedirectHosts) > 16 {
		return errors.New("at most 16 extra registration callback hosts are supported")
	}
	for _, host := range c.DCRRedirectHosts {
		if !validRedirect("https://"+host+"/") || strings.ContainsAny(host, "/:@") || host != strings.ToLower(host) {
			return fmt.Errorf("invalid registration callback host %q", host)
		}
	}
	return nil
}

// resource returns the configured protected resource with exactly this URL.
func (c Config) resource(raw string) (Resource, bool) {
	for _, r := range c.Resources {
		if r.URL == raw {
			return r, true
		}
	}
	return Resource{}, false
}

// validResourceURL accepts an exact public HTTPS URL with a path, such as
// https://mcp.example.com/mcp. Query strings and fragments are never part of
// a resource identifier.
func validResourceURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && validRedirect(raw) && u.RawQuery == "" && u.Path != "" && u.Path != "/" && !strings.HasSuffix(u.Path, "/") && u.Port() == "" && u.Host == strings.ToLower(u.Host)
}

// issuerHost accepts one unambiguous HTTPS origin, never a URL prefix or a
// development address. Requiring exact lowercase spelling and no explicit port
// keeps browser origins, WebAuthn RP IDs, JWT claims, and host guards identical.
func issuerHost(issuer string) (string, error) {
	u, err := url.Parse(issuer)
	if err != nil || !validRedirect(issuer) || u.Path != "" || u.RawQuery != "" || strings.ContainsAny(issuer, "?#") || u.Port() != "" || u.Host != strings.ToLower(u.Host) || issuer != "https://"+u.Host {
		return "", errors.New("MCP_OAUTH_ISSUER must be an exact lowercase public HTTPS origin without a port, path, query, or fragment")
	}
	return u.Host, nil
}

func (c Config) passkeyRPID() string {
	// Config validation precedes all WebAuthn initialization and ceremonies.
	host, _ := issuerHost(c.Issuer)
	return host
}

func boundedText(value string, max int) bool {
	return value != "" && len(value) <= max && strings.TrimSpace(value) == value && !strings.ContainsFunc(value, unicode.IsControl)
}

// validScopeName accepts one RFC 6749 scope token from a bounded, readable set.
func validScopeName(scope string) bool {
	if scope == "" || len(scope) > 64 {
		return false
	}
	for _, r := range scope {
		if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') && !strings.ContainsRune(":._-", r) {
			return false
		}
	}
	return true
}

// canonicalScopes returns the requested scopes as an ordered, duplicate-free
// subset of the resource's configured scopes. Unknown scopes are rejected.
func canonicalScopes(resource Resource, scopes []string) ([]string, error) {
	if len(scopes) == 0 || len(scopes) > maxResourceScopes {
		return nil, errors.New("invalid scopes")
	}
	seen := map[string]bool{}
	for _, scope := range scopes {
		if seen[scope] || !contains(resource.Scopes, scope) {
			return nil, errors.New("invalid scopes")
		}
		seen[scope] = true
	}
	result := make([]string, 0, len(scopes))
	for _, scope := range resource.Scopes {
		if seen[scope] {
			result = append(result, scope)
		}
	}
	return result, nil
}

// parseScopes reads a space-delimited scope parameter. An omitted scope means
// the resource's full configured set, as permitted by RFC 6749 section 3.3.
func parseScopes(resource Resource, value string) ([]string, error) {
	if value == "" {
		return append([]string(nil), resource.Scopes...), nil
	}
	if len(value) > 1024 || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\t\r\n") {
		return nil, errors.New("invalid scopes")
	}
	return canonicalScopes(resource, strings.Split(value, " "))
}

func scopeSubset(scopes, allowed []string) bool {
	for _, scope := range scopes {
		found := false
		for _, candidate := range allowed {
			if candidate == scope {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func validRedirect(raw string) bool {
	if len(raw) > 2048 || !boundedText(raw, 2048) || strings.ContainsAny(raw, "\\\r\n\t ") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host == "" || u.Hostname() == "" || u.Fragment != "" || u.RawFragment != "" || u.Opaque != "" || u.RawPath != "" || u.ForceQuery {
		return false
	}
	if u.Port() != "" && u.Port() != "443" {
		return false
	}
	if strings.HasSuffix(u.Host, ":") || !strings.Contains(u.Hostname(), ".") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if net.ParseIP(host) != nil || len(host) > 253 {
		return false
	}
	for _, suffix := range []string{".localhost", ".local", ".internal", ".invalid", ".test", ".onion"} {
		if strings.HasSuffix(host, suffix) {
			return false
		}
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '-' {
				return false
			}
		}
	}
	for _, segment := range strings.Split(u.Path, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	// OAuth response parameter names must not already be embedded in a callback.
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return false
	}
	for _, name := range []string{"code", "error", "error_description", "state", "iss"} {
		if _, ok := q[name]; ok {
			return false
		}
	}
	return true
}

func strictJSON(data []byte, out any) error {
	// Reject duplicate members at all depths before decoding; security metadata
	// must have one unambiguous interpretation across JSON implementations.
	dec := json.NewDecoder(strings.NewReader(string(data)))
	if err := uniqueJSONValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err == nil {
		return errors.New("trailing JSON")
	} else if !errors.Is(err, io.EOF) {
		return err
	}
	return json.Unmarshal(data, out)
}

func uniqueJSONValue(dec *json.Decoder, depth int) error {
	if depth > 32 {
		return errors.New("JSON nesting limit exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, composite := tok.(json.Delim)
	if !composite {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			// Go's struct decoder is case insensitive; aliases must not bypass
			// the duplicate-member check (for example client_id and CLIENT_ID).
			folded := foldedJSONName(name)
			if !ok || seen[folded] {
				return errors.New("duplicate JSON member")
			}
			seen[folded] = true
			if err := uniqueJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := uniqueJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("invalid JSON delimiter")
	}
	_, err = dec.Token()
	return err
}

// encoding/json matches struct fields using Unicode simple case folding, not
// just ASCII or lowercasing. In particular long s and Kelvin sign alias s and k.
// Use one stable representative of each fold cycle to detect every such alias.
func foldedJSONName(name string) string {
	var out strings.Builder
	for _, r := range name {
		minimum := r
		for folded := unicode.SimpleFold(r); folded != r; folded = unicode.SimpleFold(folded) {
			if folded < minimum {
				minimum = folded
			}
		}
		out.WriteRune(minimum)
	}
	return out.String()
}
