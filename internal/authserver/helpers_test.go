package authserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
)

// Test fixtures. The scope names mirror a resource with read, write, and send
// permissions so scope-subset behavior is exercised with more than one scope.
const (
	Issuer          = "https://api.keymaster.example.com"
	testResourceURL = "https://mcp.example.com/mcp"
	ScopeRead       = "mail.read"
	ScopeWrite      = "mail.write"
	ScopeSend       = "mail.send"
)

func testResources() []Resource {
	return []Resource{{URL: testResourceURL, Name: "Example MCP", Scopes: []string{ScopeRead, ScopeWrite, ScopeSend}, CreatedUnix: 1}}
}

// memoryResources is the approved-server registry of the test stores, seeded
// with testResources so existing flows find their server.
type memoryResources struct {
	mu    sync.Mutex
	items map[string]Resource
}

func newMemoryResources() *memoryResources {
	m := &memoryResources{items: map[string]Resource{}}
	for _, r := range testResources() {
		m.items[r.URL] = r
	}
	return m
}
func (m *memoryResources) add(r Resource) error {
	if err := r.validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.items[r.URL]; ok {
		return ErrConflict
	}
	if len(m.items) >= maxResources {
		return ErrTooManyResources
	}
	m.items[r.URL] = r
	return nil
}
func (m *memoryResources) get(raw string) (Resource, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.items[raw]
	if !ok {
		return Resource{}, ErrNotFound
	}
	return r, nil
}
func (m *memoryResources) list() []Resource {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Resource{}
	for _, r := range m.items {
		out = append(out, r)
	}
	sortResources(out)
	return out
}
func (m *memoryResources) remove(raw string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.items[raw]; !ok {
		return ErrNotFound
	}
	delete(m.items, raw)
	return nil
}

func (m *coreMemoryStore) AddResource(_ context.Context, r Resource) error { return m.resources.add(r) }
func (m *coreMemoryStore) GetResource(_ context.Context, raw string) (Resource, error) {
	return m.resources.get(raw)
}
func (m *coreMemoryStore) ListResources(context.Context) ([]Resource, error) {
	return m.resources.list(), nil
}
func (m *coreMemoryStore) RemoveResource(_ context.Context, raw string) error {
	return m.resources.remove(raw)
}
func (s *browserMemoryStore) AddResource(_ context.Context, r Resource) error {
	return s.resources.add(r)
}
func (s *browserMemoryStore) GetResource(_ context.Context, raw string) (Resource, error) {
	return s.resources.get(raw)
}
func (s *browserMemoryStore) ListResources(context.Context) ([]Resource, error) {
	return s.resources.list(), nil
}
func (s *browserMemoryStore) RemoveResource(_ context.Context, raw string) error {
	return s.resources.remove(raw)
}

var deploymentIssuers = []string{Issuer, "https://keymaster-owner.vercel.app", "https://auth.owner.example.com"}

// clientRedirect returns the client callback that a consent submission sends
// the browser to (see continueToClient), or "" when it did not.
func clientRedirect(response *httptest.ResponseRecorder) string {
	refresh := response.Header().Get("Refresh")
	if response.Code != http.StatusOK || !strings.HasPrefix(refresh, "0;url=") {
		return ""
	}
	return strings.TrimPrefix(refresh, "0;url=")
}
