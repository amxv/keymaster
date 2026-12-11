package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/amxv/keymaster/internal/authserver"
)

const resourcesUsage = "usage: keymaster resources list | add URL NAME | remove URL"

// resources lists or edits the approved servers directly in Redis. Servers are
// normally added by approving the first connection to them; this is for
// operators who want to pre-approve, rename or retire one from a terminal.
func resources(args []string) error {
	if len(args) == 0 {
		return errors.New(resourcesUsage)
	}
	store, err := storeFromEnv()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	switch {
	case args[0] == "list" && len(args) == 1:
		list, err := store.ListResources(ctx)
		if err != nil {
			return err
		}
		for _, r := range list {
			fmt.Printf("%s\t%s\t%s\n", r.Name, r.URL, time.Unix(r.CreatedUnix, 0).UTC().Format("2006-01-02"))
		}
		return nil
	case args[0] == "add" && len(args) == 3:
		r := authserver.Resource{URL: args[1], Name: args[2], Scopes: []string{authserver.DefaultScope}, CreatedUnix: time.Now().Unix()}
		if err := store.AddResource(ctx, r); err != nil {
			if errors.Is(err, authserver.ErrConflict) {
				return fmt.Errorf("%s is already approved", r.URL)
			}
			return err
		}
		fmt.Printf("approved %s (%s)\n", r.URL, r.Name)
		return nil
	case args[0] == "remove" && len(args) == 2:
		if err := store.RemoveResource(ctx, args[1]); err != nil {
			if errors.Is(err, authserver.ErrNotFound) {
				return fmt.Errorf("%s is not approved", args[1])
			}
			return err
		}
		revoked, err := store.RevokeResourceGrants(ctx, args[1])
		if err != nil {
			return err
		}
		fmt.Printf("removed %s and revoked %d connection(s)\n", args[1], revoked)
		return nil
	}
	return errors.New(resourcesUsage)
}
