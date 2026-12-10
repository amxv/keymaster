package authserver

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
)

const passkeyRPID = "api.keymaster.example.com"

func coreTestConfig(t *testing.T) Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return Config{Issuer: Issuer, Resources: testResources(), OwnerSubject: "test-owner", SigningKeyID: "test-key", SigningKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), Clients: []Client{{ID: "test-client", Name: "Test Client", RedirectURIs: []string{"https://client.example.com/callback"}}}}
}

func TestCoreConfigFailsClosed(t *testing.T) {
	base := coreTestConfig(t)
	for _, test := range []struct {
		name   string
		change func(*Config)
	}{
		{"issuer path", func(c *Config) { c.Issuer = Issuer + "/oauth" }},
		{"issuer http", func(c *Config) { c.Issuer = "http://api.keymaster.example.com" }},
		{"no resources", func(c *Config) { c.Resources = nil }},
		{"resource slash", func(c *Config) { c.Resources = []Resource{{URL: testResourceURL + "/", Name: "x"}} }},
		{"resource root", func(c *Config) { c.Resources = []Resource{{URL: "https://mcp.example.com", Name: "x"}} }},
		{"resource http", func(c *Config) { c.Resources = []Resource{{URL: "http://mcp.example.com/mcp", Name: "x"}} }},
		{"resource query", func(c *Config) { c.Resources = []Resource{{URL: "https://mcp.example.com/mcp?key=1", Name: "x"}} }},
		{"resource name missing", func(c *Config) { c.Resources = []Resource{{URL: testResourceURL}} }},
		{"duplicate resource", func(c *Config) { c.Resources = append(testResources(), testResources()...) }},
		{"invalid scope", func(c *Config) { c.Resources = []Resource{{URL: testResourceURL, Name: "x", Scopes: []string{"a b"}}} }},
		{"duplicate scope", func(c *Config) {
			c.Resources = []Resource{{URL: testResourceURL, Name: "x", Scopes: []string{"mcp", "mcp"}}}
		}},
		{"owner missing", func(c *Config) { c.OwnerSubject = "" }},
		{"multiowner", func(c *Config) { c.OwnerSubject = "owner-a,owner-b" }},
		{"owner controls", func(c *Config) { c.OwnerSubject = "a\nb" }},
		{"private key missing", func(c *Config) { c.SigningKeyPEM = "" }},
		{"private key malformed", func(c *Config) { c.SigningKeyPEM = "unusable" }},
		{"key ID missing", func(c *Config) { c.SigningKeyID = "" }},
		{"bootstrap malformed", func(c *Config) { c.BootstrapTokenHash = "not-a-hash" }},
		{"long client ID", func(c *Config) {
			c.Clients = []Client{{ID: strings.Repeat("a", 513), Name: "Client", RedirectURIs: []string{"https://client.example.com/callback"}}}
		}},
		{"duplicate client", func(c *Config) { c.Clients = append(c.Clients, c.Clients[0]) }},
		{"reserved client", func(c *Config) {
			c.Clients = []Client{{ID: ChatGPTClientID, Name: "ChatGPT", RedirectURIs: []string{ChatGPTRedirectURI}}}
		}},
		{"dynamic-looking client", func(c *Config) {
			c.Clients = []Client{{ID: "dcr_spoof", Name: "Spoof", RedirectURIs: []string{"https://client.example.com/callback"}}}
		}},
		{"registration host with path", func(c *Config) { c.DCRRedirectHosts = []string{"grok.com/connectors"} }},
		{"registration host uppercase", func(c *Config) { c.DCRRedirectHosts = []string{"Grok.com"} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := base
			c.Resources = testResources()
			test.change(&c)
			if _, err := New(c, newCoreMemoryStore()); err == nil {
				t.Fatal("unsafe configuration accepted")
			}
		})
	}
	if _, err := New(base, nil); err == nil {
		t.Fatal("nil store accepted")
	}
	var typedNil *RedisStore
	if _, err := New(base, typedNil); err == nil {
		t.Fatal("typed nil store accepted")
	}
	noClients := base
	noClients.Clients = nil
	if _, err := New(noClients, newCoreMemoryStore()); err != nil {
		t.Fatal("pinned identities alone rejected", err)
	}
	defaulted := base
	defaulted.Resources = []Resource{{URL: testResourceURL, Name: "Default"}}
	s, err := New(defaulted, newCoreMemoryStore())
	if err != nil || len(s.config.Resources[0].Scopes) != 1 || s.config.Resources[0].Scopes[0] != DefaultScope {
		t.Fatal("resource without scopes did not default to mcp", err)
	}
}

func TestCoreConfigFromEnv(t *testing.T) {
	c := coreTestConfig(t)
	resources, _ := json.Marshal(c.Resources)
	for name, value := range map[string]string{
		"KEYMASTER_ISSUER": Issuer, "KEYMASTER_OWNER_SUBJECT": c.OwnerSubject, "KEYMASTER_SIGNING_KEY_PEM": c.SigningKeyPEM, "KEYMASTER_SIGNING_KEY_ID": c.SigningKeyID,
		"KEYMASTER_RESOURCES_JSON": string(resources), "KEYMASTER_CLIENTS_JSON": "", "KEYMASTER_VERIFICATION_KEYS_JSON": "", "KEYMASTER_BOOTSTRAP_TOKEN_HASH": "",
		"KEYMASTER_DCR_REDIRECT_HOSTS": " grok.com , ",
	} {
		t.Setenv(name, value)
	}
	got, err := ConfigFromEnv()
	if err != nil || len(got.Resources) != 1 || got.Resources[0].URL != testResourceURL || len(got.DCRRedirectHosts) != 1 || got.DCRRedirectHosts[0] != "grok.com" {
		t.Fatalf("valid config: %v %+v", err, got)
	}
	raw, _ := json.Marshal(c.Clients)
	t.Setenv("KEYMASTER_CLIENTS_JSON", string(raw))
	if _, err := ConfigFromEnv(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEYMASTER_CLIENTS_JSON", `[{"client_id":"one","client_id":"two"}]`)
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("ambiguous clients JSON accepted")
	}
	t.Setenv("KEYMASTER_CLIENTS_JSON", "")
	t.Setenv("KEYMASTER_RESOURCES_JSON", "")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("missing resources accepted")
	}
	t.Setenv("KEYMASTER_RESOURCES_JSON", `[{"resource":"https://mcp.example.com/mcp","name":"a","resource":"https://evil.example.com/mcp"}]`)
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("ambiguous resources JSON accepted")
	}
}

func TestCoreRedirectAndScopeValidation(t *testing.T) {
	for _, raw := range []string{"http://client.example.com/callback", "https://client.example.com/callback#x", "https://user@client.example.com/callback", "https://client.example.com:444/cb", "https://127.0.0.1/cb", "https://service.local/cb", "https://client.example.com/a/../cb", "https://client.example.com/%2fcb", "https://client.example.com/cb?code=old", "https://client.example.com/cb?iss=bad", "https://client.example.com/cb?state=old", "https://client.example.com\\@evil.com/cb", "https://client.example.com:/cb"} {
		if validRedirect(raw) {
			t.Errorf("unsafe redirect accepted: %s", raw)
		}
	}
	if !validRedirect("https://client.example.com/callback?fixed=1") {
		t.Fatal("exact query callback rejected")
	}
	r := testResources()[0]
	for _, scope := range []string{"mail.read mail.read", "mail.read openid", "mail.read\tmail.send", " mail.read", "mail.read ", "mail.read  mail.send"} {
		if _, err := parseScopes(r, scope); err == nil {
			t.Errorf("invalid scope accepted: %q", scope)
		}
	}
	got, err := parseScopes(r, "mail.send mail.read mail.write")
	if err != nil || strings.Join(got, " ") != "mail.read mail.write mail.send" {
		t.Fatalf("scope canonicalization %v %v", got, err)
	}
	got, err = parseScopes(r, "")
	if err != nil || strings.Join(got, " ") != "mail.read mail.write mail.send" {
		t.Fatalf("omitted scope did not default to the resource's scopes %v %v", got, err)
	}
	if got, err = parseScopes(r, ScopeWrite); err != nil || strings.Join(got, " ") != ScopeWrite {
		t.Fatalf("single scope rejected %v %v", got, err)
	}
}

func TestCoreStrictJSON(t *testing.T) {
	for _, input := range []string{`{"a":1,"a":2}`, `{"a":1,"A":2}`, `{"bootstrap_token":"first","bootſtrap_token":"second"}`, `{"key":1,"Key":2}`, `{"nested":{"a":1,"a":2}}`, `[{"a":1,"a":2}]`, `{} {}`, strings.Repeat("[", 34) + "0" + strings.Repeat("]", 34)} {
		var out any
		if strictJSON([]byte(input), &out) == nil {
			t.Errorf("ambiguous JSON accepted: %s", input)
		}
	}
	var out any
	if err := strictJSON([]byte(`{"valid":[1,true,null,{"key":"value"}]}`), &out); err != nil {
		t.Fatal(err)
	}
}
