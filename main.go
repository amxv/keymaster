// Command keymaster serves the authorization server as a native Go HTTP
// server. Vercel runs it with framework "go" so /.well-known routes natively.
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/amxv/keymaster/internal/authserver"
	"github.com/amxv/keymaster/internal/redisrest"
)

// Version is the deployed keymaster version.
const Version = "0.1.0"

func newHandler() http.Handler {
	mux := http.NewServeMux()
	configured := false
	var server *authserver.Server
	config, err := authserver.ConfigFromEnv()
	if err == nil {
		var redis *redisrest.Client
		redis, err = redisrest.New(os.Getenv("KEYMASTER_REDIS_REST_URL"), os.Getenv("KEYMASTER_REDIS_REST_TOKEN"))
		if err == nil {
			var store *authserver.RedisStore
			store, err = authserver.NewRedisStore(redis, config.OwnerSubject)
			if err == nil {
				server, err = authserver.New(config, store)
			}
		}
	}
	if err != nil {
		// Never echo configuration values; the message names only what failed.
		log.Printf("keymaster unavailable: %v", err)
	} else {
		configured = true
		handler := server.Handler()
		mux.Handle(authserver.MetadataPath, handler)
		mux.Handle("/oauth/", handler)
	}
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		status := map[string]any{"service": "keymaster", "version": Version, "configured": configured}
		if configured {
			resources := []string{}
			for _, resource := range server.Resources() {
				resources = append(resources, resource.URL)
			}
			status["resources"] = resources
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(status)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if configured {
			http.Redirect(w, r, "/oauth/grants", http.StatusSeeOther)
			return
		}
		http.Error(w, "keymaster is not configured", http.StatusServiceUnavailable)
	})
	return secureHeaders(mux)
}

func secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if strings.ContainsAny(r.Host, "\r\n") {
			http.Error(w, "invalid host", http.StatusBadRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	server := &http.Server{Addr: ":" + port, Handler: newHandler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10}
	log.Print("keymaster listening")
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal("server stopped")
	}
}
