package authserver

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

func TestRedisResourceRegistry(t *testing.T) {
	a, b, _ := oauthRedisFixture(t)
	ctx := context.Background()
	r := Resource{URL: "https://tools.example.com/mcp", Name: "tools.example.com", Scopes: []string{"mcp"}, CreatedUnix: 100}
	if _, err := a.GetResource(ctx, r.URL); !errors.Is(err, ErrNotFound) {
		t.Fatal("unknown server found", err)
	}
	if err := a.AddResource(ctx, r); err != nil {
		t.Fatal(err)
	}
	if err := b.AddResource(ctx, r); !errors.Is(err, ErrConflict) {
		t.Fatal("duplicate server added", err)
	}
	got, err := b.GetResource(ctx, r.URL)
	if err != nil || got.Name != r.Name || got.CreatedUnix != 100 {
		t.Fatal("server not shared across instances", got, err)
	}
	if err := a.AddResource(ctx, Resource{URL: "https://tools.example.com/mcp/", Name: "x", Scopes: []string{"mcp"}, CreatedUnix: 1}); err == nil {
		t.Fatal("malformed server URL stored")
	}
	for i := 1; i < maxResources; i++ {
		if err := a.AddResource(ctx, Resource{URL: fmt.Sprintf("https://s%d.example.com/mcp", i), Name: "s", Scopes: []string{"mcp"}, CreatedUnix: int64(100 + i)}); err != nil {
			t.Fatal(i, err)
		}
	}
	if err := a.AddResource(ctx, Resource{URL: "https://overflow.example.com/mcp", Name: "o", Scopes: []string{"mcp"}, CreatedUnix: 1}); !errors.Is(err, ErrTooManyResources) {
		t.Fatal("server limit not enforced", err)
	}
	list, err := a.ListResources(ctx)
	if err != nil || len(list) != maxResources || list[0].URL != r.URL {
		t.Fatal("list order or size wrong", len(list), err)
	}
	if err := a.RemoveResource(ctx, r.URL); err != nil {
		t.Fatal(err)
	}
	if err := a.RemoveResource(ctx, r.URL); !errors.Is(err, ErrNotFound) {
		t.Fatal("double removal succeeded", err)
	}
	if _, err := a.Reset(ctx, ResetLostPasskeys, true); err != nil {
		t.Fatal(err)
	}
	if list, _ := a.ListResources(ctx); len(list) != maxResources-1 {
		t.Fatal("lost-passkey reset removed approved servers", len(list))
	}
	if _, err := a.Reset(ctx, ResetCompromised, true); err != nil {
		t.Fatal(err)
	}
	if list, _ := a.ListResources(ctx); len(list) != 0 {
		t.Fatal("compromised reset kept approved servers", len(list))
	}
}
