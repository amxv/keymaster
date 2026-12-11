package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// /healthz is public, so it must not list the protected servers.
func TestHealthzDoesNotListResources(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	for name, value := range map[string]string{
		"KEYMASTER_ISSUER":           "https://api.keymaster.example.com",
		"KEYMASTER_OWNER_SUBJECT":    "owner",
		"KEYMASTER_SIGNING_KEY_PEM":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"KEYMASTER_SIGNING_KEY_ID":   "test-key",
		"KEYMASTER_RESOURCES_JSON":   `[{"resource":"https://private-tools.example.com/mcp","name":"Private"}]`,
		"KEYMASTER_REDIS_REST_URL":   "https://redis.example.com",
		"KEYMASTER_REDIS_REST_TOKEN": "test-token-value",
	} {
		t.Setenv(name, value)
	}
	res := httptest.NewRecorder()
	newHandler().ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	var status map[string]any
	if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &status) != nil {
		t.Fatalf("healthz: %d %s", res.Code, res.Body)
	}
	if status["configured"] != true {
		t.Fatalf("test configuration rejected: %s", res.Body)
	}
	if _, listed := status["resources"]; listed || strings.Contains(res.Body.String(), "private-tools") {
		t.Fatalf("healthz lists protected servers: %s", res.Body)
	}
}
