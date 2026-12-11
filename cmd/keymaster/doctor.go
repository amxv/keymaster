package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var challengeMetadata = regexp.MustCompile(`resource_metadata="([^"]+)"`)

type check struct {
	failures int
}

func (c *check) ok(format string, args ...any) { fmt.Printf("  ok    "+format+"\n", args...) }
func (c *check) fail(format string, args ...any) {
	c.failures++
	fmt.Printf("  FAIL  "+format+"\n", args...)
}

func doctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	issuerFlag := fs.String("keymaster", "", "expected keymaster URL, KEYMASTER_URL (default: the one the server names)")
	if len(args) == 0 {
		return errors.New("usage: keymaster doctor MCP_URL [--keymaster URL]")
	}
	target := args[0]
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || u.RawQuery != "" {
		return errors.New("MCP_URL must be the server's https URL without a query string")
	}
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	c := &check{}
	fmt.Println("MCP server", target)

	// 1. Unauthenticated calls must get a 401 with an RFC 9728 pointer.
	start := time.Now()
	res, err := client.Post(target, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
	if err != nil {
		return err
	}
	res.Body.Close()
	elapsed := time.Since(start)
	challenge := res.Header.Get("WWW-Authenticate")
	match := challengeMetadata.FindStringSubmatch(challenge)
	if res.StatusCode != http.StatusUnauthorized || match == nil {
		c.fail("unauthenticated POST returned %d with challenge %q (need 401 with resource_metadata)", res.StatusCode, challenge)
		return finish(c)
	}
	c.ok("unauthenticated POST gets 401 with resource_metadata in %s", elapsed.Round(time.Millisecond))
	if elapsed > 5*time.Second {
		c.fail("the 401 took %s; Claude allows 10s for the whole discovery", elapsed)
	}

	// 2. The legacy URL key must not bypass OAuth.
	res, err = client.Post(target+"?key=keymaster-doctor-probe", "application/json", strings.NewReader("{}"))
	if err == nil {
		res.Body.Close()
		if res.StatusCode == http.StatusUnauthorized {
			c.ok("a ?key= URL is refused (401)")
		} else {
			c.fail("a ?key= URL returned %d; the old URL key path must be removed", res.StatusCode)
		}
	}

	// 3. A malformed bearer token is rejected quickly with invalid_token.
	req, _ := http.NewRequest(http.MethodPost, target, strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer not-a-token")
	req.Header.Set("Content-Type", "application/json")
	if res, err = client.Do(req); err == nil {
		res.Body.Close()
		if res.StatusCode == http.StatusUnauthorized && strings.Contains(res.Header.Get("WWW-Authenticate"), `error="invalid_token"`) {
			c.ok("a malformed bearer token gets 401 invalid_token")
		} else {
			c.fail("a malformed bearer token returned %d %q", res.StatusCode, res.Header.Get("WWW-Authenticate"))
		}
	}

	// 4. Protected resource metadata names this exact URL and one issuer.
	var prm struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
		ScopesSupported      []string `json:"scopes_supported"`
	}
	if err := getJSON(client, match[1], &prm); err != nil {
		c.fail("resource metadata %s: %v", match[1], err)
		return finish(c)
	}
	if prm.Resource != target {
		c.fail("resource metadata names %q, but the URL you connect is %q; they must match exactly", prm.Resource, target)
	} else {
		c.ok("resource metadata names this exact URL")
	}
	if len(prm.AuthorizationServers) == 0 {
		c.fail("resource metadata lists no authorization server")
		return finish(c)
	}
	issuer := prm.AuthorizationServers[0]
	if *issuerFlag != "" && issuer != *issuerFlag {
		c.fail("resource metadata names keymaster %q, expected %q", issuer, *issuerFlag)
	} else {
		c.ok("authorization server %s (Claude uses only the first entry)", issuer)
	}

	// 5. Authorization server metadata suits the assistants.
	fmt.Println("keymaster", issuer)
	var as map[string]any
	if err := getJSON(client, issuer+"/.well-known/oauth-authorization-server", &as); err != nil {
		c.fail("authorization server metadata: %v", err)
		return finish(c)
	}
	if as["issuer"] != issuer {
		c.fail("issuer field %v does not match %s exactly", as["issuer"], issuer)
	} else {
		c.ok("issuer matches")
	}
	methods, _ := as["token_endpoint_auth_methods_supported"].([]any)
	if as["client_id_metadata_document_supported"] == true && len(methods) > 0 && methods[0] == "none" {
		c.ok("client ID metadata documents advertised with public clients (ChatGPT, Claude)")
	} else {
		c.fail("CIMD or the \"none\" token auth method is missing; Claude would fall back to DCR")
	}
	if as["authorization_response_iss_parameter_supported"] == true {
		c.ok("RFC 9207 iss on callbacks (stable ChatGPT redirect)")
	} else {
		c.fail("authorization_response_iss_parameter_supported is not true")
	}
	if as["registration_endpoint"] != nil {
		c.ok("registration endpoint present (Gemini, Muse, Grok)")
	} else {
		c.fail("no registration_endpoint; Gemini requires one")
	}
	if scopes, _ := as["scopes_supported"].([]any); !containsAll(scopes, prm.ScopesSupported) {
		c.fail("the server's scopes %v are not all offered by keymaster %v", prm.ScopesSupported, scopes)
	}

	// 6. Keys are published.
	var jwks struct {
		Keys []map[string]any `json:"keys"`
	}
	jwksURL, _ := as["jwks_uri"].(string)
	if err := getJSON(client, jwksURL, &jwks); err != nil || len(jwks.Keys) == 0 {
		c.fail("JWKS %s: %v", jwksURL, err)
	} else {
		c.ok("JWKS publishes %d key(s)", len(jwks.Keys))
	}
	return finish(c)
}

func containsAll(have []any, want []string) bool {
	for _, w := range want {
		found := false
		for _, h := range have {
			if h == w {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func getJSON(client *http.Client, target string, out any) error {
	res, err := client.Get(target)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", res.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}

func finish(c *check) error {
	if c.failures > 0 {
		return fmt.Errorf("%d check(s) failed", c.failures)
	}
	fmt.Println("all checks passed")
	return nil
}
