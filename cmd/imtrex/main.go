// Command imtrex runs the IMTREX backend: the dual SQLite graph stores,
// the event-driven exploration engine, and the JSON HTTP API consumed by the
// shadcn/ui frontend.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/agent"
	"github.com/RabbITCybErSeC/IMTREX/config"
	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/server"
)

// version is the build version, injected at release time via
// -ldflags "-X main.version=<tag>". Defaults to "dev" for local builds.
var version = "dev"

const banner = `
 ___ __  __ _____ ____  _____ __  __
|_ _|  \/  |_   _|  _ \| ____|\  \/
 | || |\/| | | | | |_) |  _|   \  /
 | || |  | | | | |  _ <| |___  /  \
|___|_|  |_| |_| |_| \_\|_____|/_/\_\
`

// printBanner writes the startup banner + version/runtime info to stdout.
func printBanner(addr string) {
	fmt.Print(banner)
	fmt.Println("  AI-driven autonomous penetration testing system")
	fmt.Printf("  version %s  -  %s/%s  -  %s  -  listening on %s\n\n",
		version, runtime.GOOS, runtime.GOARCH, runtime.Version(), addr)
}

// main only maps run's result onto the process exit code.
func main() {
	os.Exit(run())
}

func run() int {
	var (
		addr          = flag.String("addr", "127.0.0.1:8787", "HTTP listen address")
		dataDir       = flag.String("data", filepath.Join(config.BaseDir(), "data"), "data directory for SQLite stores (default: data/ next to the executable)")
		proxy         = flag.String("proxy", "127.0.0.1:8788", "traffic recording proxy address (empty to disable)")
		rotateSecrets = flag.Bool("rotate-secrets", false, "rotate the database encryption key, revoke all sessions, and exit")
	)
	flag.Parse()

	if *rotateSecrets {
		if conflicts := rotateSecretsFlagConflicts(); len(conflicts) > 0 {
			fmt.Fprintf(os.Stderr, "-rotate-secrets cannot be combined with %s\n", strings.Join(conflicts, ", "))
			return 2
		}
		if err := rotateSecretsCommand(); err != nil {
			log.Printf("[rotate-secrets] %v", err)
			return 1
		}
		log.Printf("[rotate-secrets] secret key rotated; existing user sessions were revoked")
		return 0
	}

	// hand the build version to the server package so GET /api/health can report it
	// to the frontend top bar.
	server.BuildVersion = version

	printBanner(*addr)

	// capture backend logs into the in-memory sink (still to stderr) so the /logs
	// page can show a live log stream. Do this first, to catch startup logs too.
	server.StartLogCapture()

	// surface which config file the binary reads (absolute, so `go run`'s relative
	// "config.json" — resolved against the CWD — is unambiguous).
	cfgPath := config.Path()
	if abs, e := filepath.Abs(cfgPath); e == nil {
		cfgPath = abs
	}
	if _, e := os.Stat(cfgPath); e == nil {
		log.Printf("[config] config file: %s", cfgPath)
	} else {
		log.Printf("[config] config file: %s (does not exist — only the IMTREX_PG_DSN environment variable will be tried)", cfgPath)
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, shutdown := shutdownContext(sigCtx)
	defer shutdown(agent.AbortShutdown)

	mgr, err := server.NewManager(*dataDir, *proxy)
	if err != nil {
		log.Fatalf("open stores: %v", err)
	}
	defer mgr.Close()

	skillDir := config.SkillDir()
	if abs, err := filepath.Abs(skillDir); err == nil {
		skillDir = abs
	}
	log.Printf("[config] skill directory: %s", skillDir)
	srv := server.New(ctx, mgr, skillDir, *dataDir, config.KeyDir())
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("IMTREX %s backend listening on %s (data=%s, workers=%d)", version, *addr, *dataDir, mgr.Workers())
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("serve: %v", err)
		}
	}()

	<-ctx.Done()

	log.Println("shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	return 0
}

func rotateSecretsFlagConflicts() []string {
	var conflicts []string
	flag.Visit(func(current *flag.Flag) {
		if current.Name != "rotate-secrets" {
			conflicts = append(conflicts, "-"+current.Name)
		}
	})
	return conflicts
}

func rotateSecretsCommand() error {
	if strings.TrimSpace(os.Getenv("IMTREX_SECRET_KEY")) != "" {
		return fmt.Errorf("IMTREX_SECRET_KEY is set; unset it and use secret.key before rotating")
	}
	dsn, source, err := db.DSN()
	if err != nil {
		return fmt.Errorf("resolve database configuration: %w", err)
	}
	log.Printf("[rotate-secrets] database configuration source: %s", source)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pg, err := db.Open(dsn)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer pg.Close()
	if err := db.RotateSecretKeyFile(ctx, pg, db.SecretKeyPath()); err != nil {
		return err
	}
	return nil
}

// shutdownContext deliberately does not derive from signalCtx. If it did, the
// parent's plain context.Canceled could win the race before AbortShutdown was
// attached to the child, losing the diagnostic cause in every running Agent.
func shutdownContext(signalCtx context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, shutdown := context.WithCancelCause(context.Background())
	go func() {
		select {
		case <-signalCtx.Done():
			shutdown(agent.AbortShutdown)
		case <-ctx.Done():
		}
	}()
	return ctx, shutdown
}
