// Command kaneo starts the Go implementation of the Kaneo API and serves the
// prebuilt web application on the same origin.
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/neurorune/kaneo/internal/api"
	"github.com/neurorune/kaneo/internal/config"
	"github.com/neurorune/kaneo/internal/store"
	"github.com/neurorune/kaneo/web"
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("kaneo: ")

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("configuration: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	db, err := store.Open(ctx, cfg.DatabasePath, envInt("DB_POOL_SIZE", 10))
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	defer db.Close()

	if os.Getenv("KANEO_SKIP_MIGRATIONS") != "1" {
		if err := db.Migrate(ctx); err != nil {
			log.Fatalf("migrations: %v", err)
		}
	}

	var webHandler http.Handler
	if cfg.WebDir != "" {
		webHandler = http.FileServer(http.Dir(cfg.WebDir))
		log.Printf("serving web assets from %s", cfg.WebDir)
	} else {
		webHandler = web.Handler(os.Getenv("KANEO_WEB_API_URL"), os.Getenv("KANEO_WEB_CLIENT_URL"))
	}

	server := api.New(cfg, db, webHandler)
	// Due-date reminder delivery runs in the background for the server's
	// lifetime; KANEO_DISABLE_SCHEDULER=1 turns it off.
	server.StartNotificationScheduler(ctx)
	httpServer := &http.Server{
		Addr:              ":" + strconv.Itoa(cfg.Port),
		Handler:           server.Router(),
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      0, // WebSocket connections are long lived.
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		log.Printf("listening on %s (revision %s)", httpServer.Addr, cfg.RepoRevision)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("http: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	log.Print("shutting down")

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer shutdownCancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		log.Printf("shutdown: %v", err)
	}
}

func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}
