package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	goruntime "runtime"
	"syscall"
	"time"

	"github.com/debugactiveprocess/MaldocTrace"
	"github.com/debugactiveprocess/MaldocTrace/extractor"
	"github.com/debugactiveprocess/MaldocTrace/internal/httpapi"
	varuntime "github.com/debugactiveprocess/MaldocTrace/vba/runtime"
)

// tokenEnv holds the optional bearer token of serve. It is read from the
// environment so it does not show in the process list.
const tokenEnv = "MALDOCTRACE_TOKEN"

// runServe starts the HTTP service: POST /analyze takes a file and returns
// its report. It only listens; the analysis makes no network request.
func runServe(args []string) error {
	fs := flagSet("serve")
	listen := fs.String("listen", "127.0.0.1:8080", "`address` to listen on (the default accepts local connections only)")
	timeout := fs.Duration("timeout", 120*time.Second, "per-file analysis timeout; a request may ask for less with ?timeout=")
	maxSize := fs.Int64("max-size", 64, "largest input accepted, in `MiB`")
	workers := fs.Int("workers", goruntime.NumCPU(), "analyses that run at the same time")
	queue := fs.Int("queue", -1, "requests that may wait for a worker before the service answers 503 (default: 4 per worker)")
	maxSteps := fs.Int("max-steps", varuntime.DefaultLimits().MaxSteps, "interpreter step budget (see analyze --max-steps)")
	var passwords stringList
	fs.Var(&passwords, "password", "extra `password` to try on encrypted documents (repeatable); a request adds its own with ?password=")
	if _, err := parse(fs, args); err != nil {
		if err == flag.ErrHelp {
			return err
		}
		return usagef("%v", err)
	}
	if fs.NArg() != 0 {
		return usagef("serve takes no file; send files to POST /analyze")
	}
	if *workers <= 0 || *timeout <= 0 || *maxSize <= 0 || *maxSteps <= 0 {
		return usagef("--workers, --timeout, --max-size and --max-steps must be positive")
	}
	if *queue < 0 {
		*queue = 4 * *workers
	}
	lim := extractor.DefaultLimits()
	lim.Passwords = passwords
	if size := *maxSize << 20; size > lim.MaxInputSize {
		lim.MaxInputSize = size
	}
	cfg := httpapi.Config{
		MaxSize: *maxSize << 20, Timeout: *timeout, Workers: *workers, Queue: *queue, Token: os.Getenv(tokenEnv),
		Options: maldoctrace.Options{
			Limits:        lim,
			RuntimeLimits: varuntime.Limits{MaxSteps: *maxSteps, MaxLoopIterations: 100_000, MaxCallDepth: 200, FixedSteps: flagGiven(fs, "max-steps")},
		},
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	srv := httpapi.NewServer(*listen, cfg)
	auth := "no token (set " + tokenEnv + " to require one)"
	if cfg.Token != "" {
		auth = "bearer token required"
	}
	fmt.Fprintf(os.Stderr, "MaldocTrace %s listening on http://%s (%d workers, %d MiB max, %s)\n", maldoctrace.Version, ln.Addr(), *workers, *maxSize, auth)
	if host, _, _ := net.SplitHostPort(ln.Addr().String()); cfg.Token == "" && !net.ParseIP(host).IsLoopback() {
		fmt.Fprintln(os.Stderr, "warning: listening beyond localhost with no token; anyone who can reach this address can submit files")
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	select {
	case err := <-done:
		return err
	case <-stop:
		ctx, cancel := context.WithTimeout(context.Background(), httpapi.Shutdown)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}
