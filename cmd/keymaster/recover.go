package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/amxv/keymaster/internal/authserver"
	"github.com/amxv/keymaster/internal/redisrest"
)

const recoverUsage = "usage: keymaster recover --lost-passkeys|--compromised [--yes]"

// recover resets owner state in Redis so a new bootstrap token can enroll a
// new passkey. It reads the same Redis and owner variables as the server and
// only counts what it would remove unless --yes is given.
func recoverOwner(args []string) error {
	fs := flag.NewFlagSet("recover", flag.ContinueOnError)
	lost := fs.Bool("lost-passkeys", false, "every passkey is lost; keep connected assistants")
	compromised := fs.Bool("compromised", false, "a passkey, session or refresh token may be in someone else's hands; disconnect every assistant")
	yes := fs.Bool("yes", false, "delete the keys instead of only counting them")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *lost == *compromised {
		return errors.New(recoverUsage)
	}
	scope := authserver.ResetLostPasskeys
	if *compromised {
		scope = authserver.ResetCompromised
	}
	store, err := storeFromEnv()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	counts, err := store.Reset(ctx, scope, *yes)
	verb := "would remove"
	if *yes {
		verb = "removed"
	}
	for _, c := range counts {
		fmt.Printf("  %-20s %s %d key(s)\n", c.Name, verb, c.Keys)
	}
	if err != nil {
		return fmt.Errorf("reset stopped: %w (run it again; it only deletes what is left)", err)
	}
	if !*yes {
		fmt.Println("Nothing was changed. Run again with --yes to apply.")
		return nil
	}
	fmt.Println("Owner state reset. Open /oauth/login and enroll with the new bootstrap token.")
	if *compromised {
		fmt.Println("Access tokens already issued stay valid for up to an hour: rotate the signing key now (keymaster keygen) and redeploy keymaster and every protected server.")
	}
	return nil
}

// storeFromEnv opens the deployment's Redis state with the same variables the
// server reads.
func storeFromEnv() (*authserver.RedisStore, error) {
	redis, err := redisrest.New(os.Getenv("KEYMASTER_REDIS_REST_URL"), os.Getenv("KEYMASTER_REDIS_REST_TOKEN"))
	if err != nil {
		return nil, errors.New("set KEYMASTER_REDIS_REST_URL and KEYMASTER_REDIS_REST_TOKEN to the deployment's Upstash REST credentials")
	}
	store, err := authserver.NewRedisStore(redis, os.Getenv("KEYMASTER_OWNER_SUBJECT"))
	if err != nil {
		return nil, errors.New("set KEYMASTER_OWNER_SUBJECT to the deployment's owner subject")
	}
	return store, nil
}
