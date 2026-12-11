package authserver

import (
	"context"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

// The owner record alone is not enough to re-enroll: BootstrapOwner also
// refuses while the enrollment lock exists. Reset removes both, and the
// compromised scope also cuts off every assistant.
func TestRedisResetRecoversEnrollment(t *testing.T) {
	a, _, bridge := oauthRedisFixture(t)
	other := testStore(t, bridge, "reset-other-"+hex.EncodeToString([]byte(t.Name())))
	t.Cleanup(func() { _, _ = other.Reset(context.Background(), ResetCompromised, true) })
	ctx := context.Background()
	owner := []byte(`{"version":1}`)
	for _, s := range []*RedisStore{a, other} {
		if ok, e := s.BootstrapOwner(ctx, owner); e != nil || !ok {
			t.Fatalf("bootstrap: %v %v", ok, e)
		}
	}
	for _, bucket := range []string{"session", "challenge", "consent", "code"} {
		if e := a.Put(ctx, bucket, "state-"+bucket, []byte(`{"v":1}`), time.Minute); e != nil {
			t.Fatal(bucket, e)
		}
	}
	g := fixtureGrant(a)
	if e := a.CreateGrant(ctx, g); e != nil {
		t.Fatal(e)
	}
	if e := a.CreateRefresh(ctx, "refresh", fixtureRefresh(g)); e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	if e := a.CreateClient(ctx, Client{ID: dynamicClientPrefix + "reset", Name: "Gemini", RedirectURIs: []string{"https://oauth-redirect.googleusercontent.com/r/x"}}, now, now.Add(DynamicClientTTL)); e != nil {
		t.Fatal(e)
	}
	if ok, e := a.Allow(ctx, "reset", 10, time.Minute); e != nil || !ok {
		t.Fatal("rate", ok, e)
	}

	// The procedure documented before Reset existed: deleting only the owner
	// record leaves enrollment locked.
	if _, e := bridge.Command(ctx, "DEL", a.prefix+"owner"); e != nil {
		t.Fatal(e)
	}
	if ok, e := a.BootstrapOwner(ctx, owner); e != nil || ok {
		t.Fatalf("enrollment reopened without clearing the lock: %v %v", ok, e)
	}

	dry, e := a.Reset(ctx, ResetLostPasskeys, false)
	if e != nil || resetTotal(dry) == 0 {
		t.Fatalf("dry run: %v %v", dry, e)
	}
	if _, e := a.Get(ctx, "session", "state-session"); e != nil {
		t.Fatal("dry run removed a session:", e)
	}

	if _, e := a.Reset(ctx, ResetLostPasskeys, true); e != nil {
		t.Fatal(e)
	}
	for _, bucket := range []string{"session", "challenge", "consent"} {
		if _, e := a.Get(ctx, bucket, "state-"+bucket); !errors.Is(e, ErrNotFound) {
			t.Fatalf("%s survived a lost-passkey reset: %v", bucket, e)
		}
	}
	if _, e := a.GetGrant(ctx, g.ID); e != nil {
		t.Fatal("lost-passkey reset removed a grant:", e)
	}
	if _, e := a.GetRefresh(ctx, "refresh"); e != nil {
		t.Fatal("lost-passkey reset removed a refresh token:", e)
	}
	if ok, e := a.BootstrapOwner(ctx, owner); e != nil || !ok {
		t.Fatalf("enrollment still locked after reset: %v %v", ok, e)
	}

	if _, e := a.Reset(ctx, ResetCompromised, true); e != nil {
		t.Fatal(e)
	}
	if _, e := a.GetGrant(ctx, g.ID); !errors.Is(e, ErrNotFound) {
		t.Fatal("grant survived a compromised reset:", e)
	}
	if _, e := a.GetRefresh(ctx, "refresh"); !errors.Is(e, ErrNotFound) {
		t.Fatal("refresh token survived a compromised reset:", e)
	}
	if _, e := a.Get(ctx, "code", "state-code"); !errors.Is(e, ErrNotFound) {
		t.Fatal("authorization code survived a compromised reset:", e)
	}
	if _, e := a.GetClient(ctx, dynamicClientPrefix+"reset"); !errors.Is(e, ErrNotFound) {
		t.Fatal("registered client survived a compromised reset:", e)
	}
	if _, e := a.LoadOwner(ctx); !errors.Is(e, ErrNotFound) {
		t.Fatal("owner survived a compromised reset:", e)
	}
	if left, e := a.Reset(ctx, ResetCompromised, false); e != nil || resetTotal(left) != 0 {
		t.Fatalf("state left after reset: %v %v", left, e)
	}
	if _, e := other.LoadOwner(ctx); e != nil {
		t.Fatal("reset reached another owner's state:", e)
	}
}

func resetTotal(counts []ResetCount) int {
	n := 0
	for _, c := range counts {
		n += c.Keys
	}
	return n
}
