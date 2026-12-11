package resource

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// The verification vectors are shared with js/keymaster-resource.test.ts, so
// the Go and Worker verifiers must agree on every token and key set. Regenerate
// them with:
//
//	KEYMASTER_WRITE_VECTORS=1 go test ./resource -run TestWriteVerifierVectors
const vectorsPath = "testdata/verifier-vectors.json"

type verifierVectors struct {
	Issuer   string        `json:"issuer"`
	Resource string        `json:"resource"`
	Owner    string        `json:"owner"`
	Now      int64         `json:"now"`
	JWKS     string        `json:"jwks"`
	Tokens   []tokenVector `json:"tokens"`
	KeySets  []keySet      `json:"key_sets"`
}

type tokenVector struct {
	Name   string `json:"name"`
	Token  string `json:"token"`
	Result string `json:"result"` // ok, invalid_token or insufficient_scope
}

// keySet is a JWKS response body. Valid sets contain the vector key, so the
// first token verifies against them.
type keySet struct {
	Name     string `json:"name"`
	Document string `json:"document"`
	Valid    bool   `json:"valid"`
}

func TestVerifierVectors(t *testing.T) {
	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var vectors verifierVectors
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if vectors.Tokens[0].Result != "ok" {
		t.Fatal("the first token vector must be valid")
	}
	now := time.Unix(vectors.Now, 0)
	verifier := func(t *testing.T, document string) *Verifier {
		client := &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(document))}, nil
		})}
		v, err := New(Config{Issuer: vectors.Issuer, Resource: vectors.Resource, OwnerSubject: vectors.Owner, HTTPClient: client})
		if err != nil {
			t.Fatal(err)
		}
		v.now = func() time.Time { return now }
		return v
	}
	v := verifier(t, vectors.JWKS)
	for _, vector := range vectors.Tokens {
		_, err := v.Verify(context.Background(), vector.Token)
		if got := vectorResult(err); got != vector.Result {
			t.Errorf("token %q: got %s, want %s", vector.Name, got, vector.Result)
		}
	}
	for _, set := range vectors.KeySets {
		_, err := verifier(t, set.Document).Verify(context.Background(), vectors.Tokens[0].Token)
		if (err == nil) != set.Valid {
			t.Errorf("key set %q: valid=%v, got error %v", set.Name, set.Valid, err)
		}
	}
}

func vectorResult(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrInsufficientScope):
		return "insufficient_scope"
	default:
		return "invalid_token"
	}
}

func TestWriteVerifierVectors(t *testing.T) {
	if os.Getenv("KEYMASTER_WRITE_VECTORS") != "1" {
		t.Skip("set KEYMASTER_WRITE_VECTORS=1 to regenerate the shared vectors")
	}
	const now = int64(1800000000)
	key := mustKey(t)
	other := mustKey(t)
	jwk := func(k *ecdsa.PrivateKey, kid string) string {
		return fmt.Sprintf(`{"kty":"EC","crv":"P-256","use":"sig","alg":"ES256","kid":%q,"x":%q,"y":%q}`, kid, b64(k.X.FillBytes(make([]byte, 32))), b64(k.Y.FillBytes(make([]byte, 32))))
	}
	k1 := jwk(key, "k1")
	sign := func(k *ecdsa.PrivateKey, header, claims string) string {
		input := b64([]byte(header)) + "." + b64([]byte(claims))
		digest := sha256.Sum256([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, k, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return input + "." + b64(sig)
	}
	vectors := verifierVectors{Issuer: "https://api.keymaster.example.com", Resource: "https://mcp.example.com/mcp", Owner: "owner", Now: now, JWKS: `{"keys":[` + k1 + `]}`}
	claims := func(changes map[string]any) string {
		c := map[string]any{"iss": vectors.Issuer, "aud": vectors.Resource, "sub": vectors.Owner, "iat": now - 60, "exp": now + 3540, "jti": "token-1", "scope": "mcp", "client_id": "https://chatgpt.com/oauth/client.json", "token_use": "access", "gid": "grant-1"}
		for k, v := range changes {
			if v == nil {
				delete(c, k)
			} else {
				c[k] = v
			}
		}
		raw, _ := json.Marshal(c)
		return string(raw)
	}
	const header = `{"alg":"ES256","typ":"at+jwt","kid":"k1"}`
	good := sign(key, header, claims(nil))
	parts := strings.Split(good, ".")
	deep := strings.Repeat(`{"a":`, 20) + "1" + strings.Repeat("}", 20)
	add := func(name, token, result string) {
		vectors.Tokens = append(vectors.Tokens, tokenVector{name, token, result})
	}
	add("valid", good, "ok")
	add("valid with nbf", sign(key, header, claims(map[string]any{"nbf": now - 60})), "ok")
	add("valid with application/at+jwt", sign(key, `{"alg":"ES256","typ":"application/at+jwt","kid":"k1"}`, claims(nil)), "ok")
	add("valid with a nested claim", sign(key, header, claims(map[string]any{"cnf": map[string]any{"jkt": "abc"}})), "ok")
	add("valid with extra scopes", sign(key, header, claims(map[string]any{"scope": "profile mcp"})), "ok")
	add("missing scope", sign(key, header, claims(map[string]any{"scope": "profile"})), "insufficient_scope")
	add("signed by another key", sign(other, header, claims(nil)), "invalid_token")
	add("unknown kid", sign(key, `{"alg":"ES256","typ":"at+jwt","kid":"k2"}`, claims(nil)), "invalid_token")
	add("tampered claims", parts[0]+"."+b64([]byte(claims(map[string]any{"sub": "someone"})))+"."+parts[2], "invalid_token")
	add("short signature", parts[0]+"."+parts[1]+"."+b64(make([]byte, 63)), "invalid_token")
	add("four segments", good+".x", "invalid_token")
	add("empty", "", "invalid_token")
	add("trailing space", good+" ", "invalid_token")
	add("HS256", sign(key, `{"alg":"HS256","typ":"at+jwt","kid":"k1"}`, claims(nil)), "invalid_token")
	add("plain JWT type", sign(key, `{"alg":"ES256","typ":"JWT","kid":"k1"}`, claims(nil)), "invalid_token")
	add("embedded key URL", sign(key, `{"alg":"ES256","typ":"at+jwt","kid":"k1","jku":"https://evil.example.com/keys"}`, claims(nil)), "invalid_token")
	add("critical header", sign(key, `{"alg":"ES256","typ":"at+jwt","kid":"k1","crit":["exp"]}`, claims(nil)), "invalid_token")
	add("duplicate header member", sign(key, `{"alg":"ES256","typ":"at+jwt","kid":"k1","kid":"k1"}`, claims(nil)), "invalid_token")
	add("oversized header", sign(key, `{"alg":"ES256","typ":"at+jwt","kid":"k1","pad":"`+strings.Repeat("x", 2100)+`"}`, claims(nil)), "invalid_token")
	add("duplicate claim", sign(key, header, strings.Replace(claims(nil), `"aud":`, `"aud":"https://other.example.com/mcp","aud":`, 1)), "invalid_token")
	add("deeply nested claim", sign(key, header, strings.Replace(claims(nil), `"gid":"grant-1"`, `"gid":`+deep, 1)), "invalid_token")
	add("claims not an object", sign(key, header, `["mcp"]`), "invalid_token")
	add("other issuer", sign(key, header, claims(map[string]any{"iss": "https://evil.example.com"})), "invalid_token")
	add("other resource", sign(key, header, claims(map[string]any{"aud": "https://other.example.com/mcp"})), "invalid_token")
	add("audience list", sign(key, header, claims(map[string]any{"aud": []string{vectors.Resource}})), "invalid_token")
	add("other subject", sign(key, header, claims(map[string]any{"sub": "someone"})), "invalid_token")
	add("refresh token", sign(key, header, claims(map[string]any{"token_use": "refresh"})), "invalid_token")
	add("expired", sign(key, header, claims(map[string]any{"iat": now - 3600, "exp": now})), "invalid_token")
	add("lifetime over an hour", sign(key, header, claims(map[string]any{"iat": now - 60, "exp": now + 3600})), "invalid_token")
	add("issued in the future", sign(key, header, claims(map[string]any{"iat": now + 120, "exp": now + 1800})), "invalid_token")
	add("not yet valid", sign(key, header, claims(map[string]any{"nbf": now + 120})), "invalid_token")
	add("string expiry", sign(key, header, claims(map[string]any{"exp": fmt.Sprint(now + 3540)})), "invalid_token")
	add("missing jti", sign(key, header, claims(map[string]any{"jti": nil})), "invalid_token")
	add("client_id with a space", sign(key, header, claims(map[string]any{"client_id": "a b"})), "invalid_token")
	add("scope with a quote", sign(key, header, claims(map[string]any{"scope": "mcp \"x"})), "invalid_token")
	add("empty scope", sign(key, header, claims(map[string]any{"scope": ""})), "invalid_token")

	rsa := `{"kty":"RSA","kid":"r1","n":"AQAB","e":"AQAB"}`
	enc := strings.Replace(jwk(other, "e1"), `"use":"sig"`, `"use":"enc"`, 1)
	many := make([]string, 17)
	for i := range many {
		many[i] = jwk(mustKey(t), fmt.Sprintf("m%d", i))
	}
	many[0] = k1
	offCurve := fmt.Sprintf(`{"kty":"EC","crv":"P-256","kid":"k1","x":%q,"y":%q}`, b64(big.NewInt(1).FillBytes(make([]byte, 32))), b64(big.NewInt(1).FillBytes(make([]byte, 32))))
	set := func(name string, valid bool, keys ...string) {
		vectors.KeySets = append(vectors.KeySets, keySet{name, `{"keys":[` + strings.Join(keys, ",") + `]}`, valid})
	}
	set("one key", true, k1)
	set("RSA and encryption keys are skipped", true, rsa, enc, k1)
	set("sixteen keys", true, many[:16]...)
	set("seventeen keys", false, many...)
	set("no keys", false)
	set("only an RSA key", false, rsa)
	set("duplicate kid", false, k1, jwk(other, "k1"))
	set("private key member", false, strings.Replace(k1, `"kty"`, `"d":"AAAA","kty"`, 1))
	set("missing kid", false, strings.Replace(k1, `"kid":"k1",`, "", 1))
	set("short coordinate", false, fmt.Sprintf(`{"kty":"EC","crv":"P-256","kid":"k1","x":%q,"y":%q}`, b64(make([]byte, 31)), b64(key.Y.FillBytes(make([]byte, 32)))))
	set("point not on the curve", false, offCurve)
	set("valid key followed by a malformed one", false, k1, fmt.Sprintf(`{"kty":"EC","crv":"P-256","kid":"k9","x":%q,"y":%q}`, b64(make([]byte, 31)), b64(key.Y.FillBytes(make([]byte, 32)))))
	set("duplicate member in a key", false, strings.Replace(k1, `"kty":"EC"`, `"kty":"EC","kty":"EC"`, 1))
	vectors.KeySets = append(vectors.KeySets,
		keySet{"not JSON", "keys", false},
		keySet{"trailing data", vectors.JWKS + " {}", false},
		keySet{"oversized response", `{"keys":[` + k1 + `],"pad":"` + strings.Repeat("x", 64*1024) + `"}`, false},
	)
	raw, err := json.MarshalIndent(vectors, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vectorsPath, append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func mustKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
