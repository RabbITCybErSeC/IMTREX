// Command imtrex runs the IMTREX backend: the dual SQLite graph stores,
// the event-driven exploration engine, and the JSON HTTP API consumed by the
// shadcn/ui frontend.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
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
	if handled, code := dispatchSubcommand(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); handled {
		return code
	}
	var (
		addr          = flag.String("addr", "127.0.0.1:8787", "HTTP listen address")
		dataDir       = flag.String("data", filepath.Join(config.BaseDir(), "data"), "data directory for SQLite stores (default: data/ next to the executable)")
		pbDataDir     = flag.String("pb-data", config.PBDataDir(), "PocketBase data directory (default: pb_data/ next to the executable)")
		proxy         = flag.String("proxy", "127.0.0.1:8788", "traffic recording proxy address (empty to disable)")
		rotateSecrets = flag.Bool("rotate-secrets", false, "rotate the database encryption key, revoke all sessions, and exit")
	)
	flag.Parse()

	if *rotateSecrets {
		if conflicts := rotateSecretsFlagConflicts(); len(conflicts) > 0 {
			fmt.Fprintf(os.Stderr, "-rotate-secrets cannot be combined with %s\n", strings.Join(conflicts, ", "))
			return 2
		}
		if err := rotateSecretsCommand(*pbDataDir); err != nil {
			log.Printf("[rotate-secrets] %v", err)
			return 1
		}
		log.Printf("[rotate-secrets] secret key rotated; existing user sessions were revoked")
		return 0
	}
	if value := strings.TrimSpace(*pbDataDir); value != "" {
		_ = os.Setenv("IMTREX_PB_DATA_DIR", value)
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
		log.Printf("[config] config file: %s (does not exist — using environment/default configuration)", cfgPath)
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
	if adminSrv, err := srv.StartPBAdminListener(ctx); err != nil {
		log.Fatalf("start pocketbase admin ui: %v", err)
	} else if adminSrv != nil {
		log.Printf("[pb-admin] PocketBase Admin UI listening on http://%s/_/", adminSrv.Addr)
	}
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

func dispatchSubcommand(args []string, stdin io.Reader, stdout, stderr io.Writer) (bool, int) {
	if len(args) == 0 {
		return false, 0
	}
	switch args[0] {
	case "backup":
		return true, runBackupCommand(args[1:], stdout, stderr)
	case "reset-password":
		return true, runResetPasswordCommand(args[1:], stdin, stderr)
	case "superuser":
		return true, runSuperuserCommand(args[1:], stdin, stderr)
	case "user":
		return true, runUserCommand(args[1:], stdin, stderr)
	default:
		return false, 0
	}
}

func runBackupCommand(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("backup", flag.ContinueOnError)
	flags.SetOutput(stderr)
	pbDataDir := flags.String("pb-data", config.PBDataDir(), "PocketBase data directory")
	outputPath := flags.String("out", "-", "output path or - for stdout")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: imtrex backup [--out <path|->] [-pb-data <dir>]")
		return 2
	}
	var output io.Writer = stdout
	var file *os.File
	if *outputPath != "-" {
		opened, err := os.OpenFile(*outputPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			fmt.Fprintf(stderr, "backup: open %s: %v\n", *outputPath, err)
			return 1
		}
		file = opened
		output = opened
	}
	request := db.AdminRequest{Operation: db.AdminBackup}
	if _, handled, err := db.DelegateAdminRequest(*pbDataDir, request, output); handled {
		if closeErr := closeBackupOutput(file); err == nil {
			err = closeErr
		}
		if err != nil {
			fmt.Fprintf(stderr, "backup: %v\n", err)
			return 1
		}
		return 0
	}
	store, err := db.Open(*pbDataDir)
	if err != nil {
		_ = closeBackupOutput(file)
		fmt.Fprintf(stderr, "backup: %v\n", err)
		return 1
	}
	defer store.Close()
	stream, cleanup, err := store.OpenTransientBackup()
	if err != nil {
		_ = closeBackupOutput(file)
		fmt.Fprintf(stderr, "backup: %v\n", err)
		return 1
	}
	defer cleanup()
	defer stream.Close()
	_, copyErr := io.Copy(output, stream)
	closeErr := closeBackupOutput(file)
	if copyErr == nil {
		copyErr = closeErr
	}
	if copyErr != nil {
		fmt.Fprintf(stderr, "backup: %v\n", copyErr)
		return 1
	}
	return 0
}

func closeBackupOutput(file *os.File) error {
	if file == nil {
		return nil
	}
	return file.Close()
}

func runResetPasswordCommand(args []string, stdin io.Reader, stderr io.Writer) int {
	flags := flag.NewFlagSet("reset-password", flag.ContinueOnError)
	flags.SetOutput(stderr)
	pbDataDir := flags.String("pb-data", config.PBDataDir(), "PocketBase data directory")
	username := flags.String("username", "", "username to reset (defaults to the sole break-glass user)")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: imtrex reset-password [--username <name>] [-pb-data <dir>]")
		return 2
	}
	password, err := readPassword(stdin, "IMTREX_NEW_PASSWORD")
	if err != nil {
		fmt.Fprintf(stderr, "reset-password: %v\n", err)
		return 1
	}
	request := db.AdminRequest{Operation: db.AdminResetPassword, Username: *username, Password: password}
	return runAdminOperation(stderr, *pbDataDir, request, func(store *db.Store) error {
		return store.ResetUserPassword(*username, password)
	})
}

func runSuperuserCommand(args []string, stdin io.Reader, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "upsert" {
		fmt.Fprintln(stderr, "usage: imtrex superuser upsert --email <email> [-pb-data <dir>]")
		return 2
	}
	flags := flag.NewFlagSet("superuser upsert", flag.ContinueOnError)
	flags.SetOutput(stderr)
	pbDataDir := flags.String("pb-data", config.PBDataDir(), "PocketBase data directory")
	email := flags.String("email", "", "superuser email")
	if err := flags.Parse(args[1:]); err != nil {
		return 2
	}
	if strings.TrimSpace(*email) == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: imtrex superuser upsert --email <email> [-pb-data <dir>]")
		return 2
	}
	password, err := readPassword(stdin, "IMTREX_PB_SUPERUSER_PASSWORD")
	if err != nil {
		fmt.Fprintf(stderr, "superuser upsert: %v\n", err)
		return 1
	}
	request := db.AdminRequest{Operation: db.AdminSuperuserUpsert, Email: *email, Password: password}
	return runAdminOperation(stderr, *pbDataDir, request, func(store *db.Store) error {
		return store.UpsertSuperuser(*email, password)
	})
}

func runUserCommand(args []string, stdin io.Reader, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: imtrex user create|disable|enable --username <name> [-pb-data <dir>]")
		return 2
	}
	action := args[0]
	if action != "create" && action != "disable" && action != "enable" {
		fmt.Fprintln(stderr, "usage: imtrex user create|disable|enable --username <name> [-pb-data <dir>]")
		return 2
	}
	flags := flag.NewFlagSet("user "+action, flag.ContinueOnError)
	flags.SetOutput(stderr)
	pbDataDir := flags.String("pb-data", config.PBDataDir(), "PocketBase data directory")
	username := flags.String("username", "", "IMTREX username")
	if err := flags.Parse(args[1:]); err != nil {
		return 2
	}
	if strings.TrimSpace(*username) == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: imtrex user create|disable|enable --username <name> [-pb-data <dir>]")
		return 2
	}
	if action == "create" {
		password, err := readPassword(stdin, "IMTREX_NEW_PASSWORD")
		if err != nil {
			fmt.Fprintf(stderr, "user create: %v\n", err)
			return 1
		}
		request := db.AdminRequest{Operation: db.AdminUserCreate, Username: *username, Password: password}
		return runAdminOperation(stderr, *pbDataDir, request, func(store *db.Store) error {
			return store.CreateUser(*username, password)
		})
	}
	operation := db.AdminUserDisable
	if action == "enable" {
		operation = db.AdminUserEnable
	}
	request := db.AdminRequest{Operation: operation, Username: *username}
	return runAdminOperation(stderr, *pbDataDir, request, func(store *db.Store) error {
		return store.SetUserDisabled(*username, action == "disable")
	})
}

func runAdminOperation(stderr io.Writer, pbDataDir string, request db.AdminRequest, offline func(*db.Store) error) int {
	if _, handled, err := db.DelegateAdminRequest(pbDataDir, request, nil); handled {
		if err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", request.Operation, err)
			return 1
		}
		return 0
	}
	store, err := db.Open(pbDataDir)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", request.Operation, err)
		return 1
	}
	defer store.Close()
	if err := offline(store); err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", request.Operation, err)
		return 1
	}
	return 0
}

func readPassword(stdin io.Reader, envName string) (string, error) {
	if value := strings.TrimRight(os.Getenv(envName), "\r\n"); value != "" {
		return value, nil
	}
	raw, err := io.ReadAll(io.LimitReader(stdin, 4096))
	if err != nil {
		return "", fmt.Errorf("read password from stdin: %w", err)
	}
	password := strings.TrimRight(string(raw), "\r\n")
	if password == "" {
		return "", fmt.Errorf("password is required via stdin or %s", envName)
	}
	return password, nil
}

func rotateSecretsFlagConflicts() []string {
	var conflicts []string
	flag.Visit(func(current *flag.Flag) {
		if current.Name == "rotate-secrets" || current.Name == "pb-data" {
			return
		}
		conflicts = append(conflicts, "-"+current.Name)
	})
	return conflicts
}

func rotateSecretsCommand(pbDataDir string) error {
	if strings.TrimSpace(os.Getenv("IMTREX_SECRET_KEY")) != "" {
		return fmt.Errorf("IMTREX_SECRET_KEY is set; unset it and use secret.key before rotating")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pg, err := db.Open(pbDataDir)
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
