package authserver

import (
	"context"
	"encoding/json"
	"errors"
)

// ResetScope selects what Reset removes from the owner's Redis state.
type ResetScope int

const (
	// ResetLostPasskeys removes the owner record, the enrollment lock and every
	// browser session and pending sign-in ceremony, so a new bootstrap token can
	// enroll a new passkey. Grants and refresh tokens are kept, so connected
	// assistants keep working.
	ResetLostPasskeys ResetScope = iota + 1
	// ResetCompromised also removes every grant, refresh token, authorization
	// code, registered client and approved server, so every assistant must
	// connect again and every server is approved again on first use.
	ResetCompromised
)

// ResetCount is the number of Redis keys one part of a reset covers.
type ResetCount struct {
	Name string
	Keys int
}

// Exact keys and key patterns under the owner prefix, in deletion order. The
// owner record goes first so no passkey sign-in can start a session while the
// session keys are being removed.
var (
	resetLost = []string{"owner", "bootstrap-disabled", "session:*", "challenge:*", "consent:*"}
	resetAll  = append(append([]string(nil), resetLost...), "code:*", "grants", "refresh:*", "family:*", "clients", "resources")
)

const (
	resetScanCount = 500
	resetMaxScans  = 10000
)

// Reset removes owner state for recovery. With apply false it only counts the
// keys it would remove. Rate-limit counters are always kept.
func (s *RedisStore) Reset(ctx context.Context, scope ResetScope, apply bool) ([]ResetCount, error) {
	var parts []string
	switch scope {
	case ResetLostPasskeys:
		parts = resetLost
	case ResetCompromised:
		parts = resetAll
	default:
		return nil, errors.New("unknown reset scope")
	}
	counts := make([]ResetCount, 0, len(parts))
	for _, part := range parts {
		keys, err := s.resetKeys(ctx, part)
		if err != nil {
			return counts, err
		}
		if apply {
			for start := 0; start < len(keys); start += 100 {
				end := min(start+100, len(keys))
				args := []any{"DEL"}
				for _, k := range keys[start:end] {
					args = append(args, k)
				}
				if _, err := s.command(ctx, args...); err != nil {
					return counts, err
				}
			}
		}
		counts = append(counts, ResetCount{Name: part, Keys: len(keys)})
	}
	return counts, nil
}

func (s *RedisStore) resetKeys(ctx context.Context, part string) ([]string, error) {
	if part[len(part)-1] != '*' {
		v, err := s.command(ctx, "EXISTS", s.prefix+part)
		if err != nil {
			return nil, err
		}
		if string(v) == "1" {
			return []string{s.prefix + part}, nil
		}
		return nil, nil
	}
	var keys []string
	cursor := "0"
	for i := 0; i < resetMaxScans; i++ {
		v, err := s.command(ctx, "SCAN", cursor, "MATCH", s.prefix+part, "COUNT", resetScanCount)
		if err != nil {
			return nil, err
		}
		var page []json.RawMessage
		var batch []string
		if json.Unmarshal(v, &page) != nil || len(page) != 2 || json.Unmarshal(page[0], &cursor) != nil || json.Unmarshal(page[1], &batch) != nil {
			return nil, ErrUnavailable
		}
		keys = append(keys, batch...)
		if cursor == "0" {
			return keys, nil
		}
	}
	return nil, errors.New("Redis scan did not finish")
}
