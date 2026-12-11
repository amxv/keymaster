package authserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Protected resources live in Redis, not configuration: the first time an
// assistant asks for a server keymaster has never seen, the owner's consent
// both adds the server and approves the assistant. Nothing is added without a
// passkey-authenticated owner decision, and every token stays bound to one
// server URL, so an unknown URL can never reach another server.

var ErrTooManyResources = errors.New("protected resource limit reached")

// Resource is one protected MCP server. URL is its exact canonical resource
// identifier (RFC 8707), which becomes the only audience of its access tokens.
type Resource struct {
	URL         string   `json:"resource"`
	Name        string   `json:"name"`
	Scopes      []string `json:"scopes"`
	CreatedUnix int64    `json:"created_unix"`
}

func (r Resource) validate() error {
	if !validResourceURL(r.URL) || !boundedText(r.Name, 128) || len(r.Scopes) == 0 || len(r.Scopes) > maxResourceScopes || r.CreatedUnix <= 0 {
		return errors.New("invalid protected resource")
	}
	seen := map[string]bool{}
	for _, scope := range r.Scopes {
		if !validScopeName(scope) || seen[scope] {
			return errors.New("invalid protected resource scope")
		}
		seen[scope] = true
	}
	return nil
}

// newResource describes a server keymaster has not seen yet. Its name is its
// host, and its scopes are the ones the client asked for, or "mcp".
func newResource(raw, scope string, now time.Time) (Resource, error) {
	if !validResourceURL(raw) {
		return Resource{}, errors.New("invalid resource")
	}
	u, _ := url.Parse(raw)
	r := Resource{URL: raw, Name: u.Hostname(), Scopes: []string{DefaultScope}, CreatedUnix: now.Unix()}
	if scope != "" {
		if len(scope) > 1024 || strings.TrimSpace(scope) != scope || strings.ContainsAny(scope, "\t\r\n") {
			return Resource{}, errors.New("invalid scopes")
		}
		r.Scopes = strings.Split(scope, " ")
	}
	return r, r.validate()
}

// resource returns the registered resource with exactly this URL.
func (s *Server) resource(ctx context.Context, raw string) (Resource, error) {
	if !validResourceURL(raw) {
		return Resource{}, ErrNotFound
	}
	return s.store.GetResource(ctx, raw)
}

// RemoveResource forgets a server and revokes every grant for it, so its
// refresh tokens stop at once and its access tokens expire within an hour.
func (s *Server) RemoveResource(ctx context.Context, raw string) error {
	if err := s.store.RemoveResource(ctx, raw); err != nil {
		return err
	}
	_, err := revokeResourceGrants(ctx, s.store, raw)
	return err
}

// RevokeResourceGrants revokes every grant for one server and reports how many.
func (s *RedisStore) RevokeResourceGrants(ctx context.Context, raw string) (int, error) {
	return revokeResourceGrants(ctx, s, raw)
}

func revokeResourceGrants(ctx context.Context, store Store, raw string) (int, error) {
	grants, err := store.ListGrants(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, g := range grants {
		if g.Resource == raw {
			if err := store.RevokeGrant(ctx, g.ID); err != nil {
				return n, err
			}
			n++
		}
	}
	return n, nil
}

// Redis representation: one owner-scoped hash, field = hash of the URL.

const addResourceScript = `if redis.call('HEXISTS',KEYS[1],ARGV[1])==1 then return 0 end; if redis.call('HLEN',KEYS[1])>=tonumber(ARGV[3]) then return -1 end; redis.call('HSET',KEYS[1],ARGV[1],ARGV[2]); return 1`

func (s *RedisStore) AddResource(ctx context.Context, r Resource) error {
	if err := r.validate(); err != nil {
		return err
	}
	raw, _ := json.Marshal(r)
	v, err := s.command(ctx, "EVAL", addResourceScript, 1, s.prefix+"resources", stateHash(r.URL), string(raw), maxResources)
	if err != nil {
		return err
	}
	switch string(v) {
	case "1":
		return nil
	case "0":
		return ErrConflict
	case "-1":
		return ErrTooManyResources
	}
	return ErrUnavailable
}

func (s *RedisStore) GetResource(ctx context.Context, raw string) (Resource, error) {
	v, err := s.command(ctx, "HGET", s.prefix+"resources", stateHash(raw))
	if err != nil {
		return Resource{}, err
	}
	data, err := decodeString(v)
	if err != nil {
		return Resource{}, err
	}
	r, err := decodeResource(data)
	if err != nil || r.URL != raw {
		return Resource{}, ErrUnavailable
	}
	return r, nil
}

func (s *RedisStore) ListResources(ctx context.Context) ([]Resource, error) {
	v, err := s.command(ctx, "HVALS", s.prefix+"resources")
	if err != nil {
		return nil, err
	}
	var values []string
	if json.Unmarshal(v, &values) != nil || len(values) > maxResources {
		return nil, ErrUnavailable
	}
	out := make([]Resource, 0, len(values))
	for _, value := range values {
		r, err := decodeResource([]byte(value))
		if err != nil {
			return nil, ErrUnavailable
		}
		out = append(out, r)
	}
	sortResources(out)
	return out, nil
}

func (s *RedisStore) RemoveResource(ctx context.Context, raw string) error {
	v, err := s.command(ctx, "HDEL", s.prefix+"resources", stateHash(raw))
	if err != nil {
		return err
	}
	if string(v) == "0" {
		return ErrNotFound
	}
	return nil
}

func decodeResource(data []byte) (Resource, error) {
	var r Resource
	if strictJSON(data, &r) != nil {
		return Resource{}, errors.New("invalid stored resource")
	}
	return r, r.validate()
}

// sortResources orders servers by when they were added, then by URL.
func sortResources(rs []Resource) {
	sort.Slice(rs, func(i, j int) bool {
		if rs[i].CreatedUnix != rs[j].CreatedUnix {
			return rs[i].CreatedUnix < rs[j].CreatedUnix
		}
		return rs[i].URL < rs[j].URL
	})
}
