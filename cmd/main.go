package main

import (
	"fmt"
	"net/http"
	"os"
	"time"

	internal "github.com/thomseddon/traefik-forward-auth/internal"
)

func main() {
	// Parse options
	config := internal.NewGlobalConfig()

	// Setup logger
	log := internal.NewDefaultLogger()

	// Perform config validation
	config.Validate()

	// Build server
	server := internal.NewServer()

	// Attach router to default server
	mux := http.NewServeMux()
	mux.HandleFunc("/", server.RootHandler)

	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", config.Port),
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	// Start
	log.Debug("Starting with config", "config", config)
	log.Info(fmt.Sprintf("Listening on :%d", config.Port))
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Error("Server failed", "error", err)
		os.Exit(1)
	}
}
