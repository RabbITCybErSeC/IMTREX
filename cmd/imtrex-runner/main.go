package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/sandbox"
)

const (
	defaultRunnerAddr    = ":8790"
	defaultDockerSocket  = "/var/run/docker.sock"
	defaultWorkspaceRoot = "/app/data"
	startupCleanupWait   = 15 * time.Second
	shutdownWait         = 10 * time.Second
)

type runnerMainConfig struct {
	Addr   string
	Runner sandbox.RunnerConfig
}

func main() {
	if err := run(); err != nil {
		log.Printf("[imtrex-runner] %v", err)
		os.Exit(1)
	}
}

func run() error {
	config, err := configFromEnv()
	if err != nil {
		return err
	}
	runner, err := sandbox.NewRunner(config.Runner)
	if err != nil {
		return err
	}
	cleanupContext, cancelCleanup := context.WithTimeout(context.Background(), startupCleanupWait)
	if err := runner.CleanupStale(cleanupContext); err != nil {
		log.Printf("[imtrex-runner] stale proxy cleanup: %v", err)
	}
	cancelCleanup()

	listener, err := net.Listen("tcp", config.Addr)
	if err != nil {
		return err
	}
	httpServer := &http.Server{
		Addr:              config.Addr,
		Handler:           runner.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	log.Printf("[imtrex-runner] listening on %s (backend=docker workspace=%s worker=%s proxy=%s)",
		listener.Addr(), config.Runner.WorkspaceRoot, config.Runner.WorkerImage, config.Runner.ProxyImage)

	signalContext, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	serveErrors := make(chan error, 1)
	go func() {
		serveErrors <- httpServer.Serve(listener)
	}()
	select {
	case <-signalContext.Done():
		log.Printf("[imtrex-runner] shutting down")
		shutdownContext, cancelShutdown := context.WithTimeout(context.Background(), shutdownWait)
		defer cancelShutdown()
		return httpServer.Shutdown(shutdownContext)
	case serveErr := <-serveErrors:
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			return serveErr
		}
		return nil
	}
}

func configFromEnv() (runnerMainConfig, error) {
	workspaceRoot := envOrDefault("IMTREX_RUNNER_WORKSPACE_ROOT", defaultWorkspaceRoot)
	auditRoot := strings.TrimSpace(os.Getenv("IMTREX_EGRESS_AUDIT_DIR"))
	if auditRoot == "" {
		auditRoot = filepath.Join(workspaceRoot, "egress")
	}
	captureCAPath := strings.TrimSpace(os.Getenv("IMTREX_CAPTURE_CA_PATH"))
	if captureCAPath == "" {
		captureCAPath = filepath.Join(workspaceRoot, "traffic", "_ca", "mitmproxy-ca-cert.pem")
	}
	token := strings.TrimSpace(os.Getenv(sandbox.RunnerTokenEnv))
	if token == "" {
		return runnerMainConfig{}, errors.New("IMTREX_RUNNER_TOKEN is required")
	}
	workerImage := envOrDefault("IMTREX_RUNNER_WORKER_IMAGE", sandbox.DefaultWorkerImage)
	proxyImage := envOrDefault("IMTREX_RUNNER_PROXY_IMAGE", sandbox.DefaultProxyImage)
	captureUpstream := strings.TrimSpace(os.Getenv(sandbox.CaptureUpstreamEnv))
	captureToken := strings.TrimSpace(os.Getenv(sandbox.CaptureTokenEnv))
	taskDNS := strings.TrimSpace(os.Getenv(sandbox.TaskDNSEnv))
	config := runnerMainConfig{
		Addr: envOrDefault("IMTREX_RUNNER_ADDR", defaultRunnerAddr),
		Runner: sandbox.RunnerConfig{
			Token:           token,
			DockerSocket:    envOrDefault("IMTREX_RUNNER_DOCKER_SOCKET", defaultDockerSocket),
			WorkerImage:     workerImage,
			ProxyImage:      proxyImage,
			WorkspaceRoot:   workspaceRoot,
			AuditRoot:       auditRoot,
			EgressNetwork:   envOrDefault("IMTREX_RUNNER_EGRESS_NETWORK", sandbox.DefaultEgressNetwork),
			CaptureNetwork:  envOrDefault("IMTREX_RUNNER_CAPTURE_NETWORK", sandbox.DefaultCaptureNetwork),
			CaptureUpstream: captureUpstream,
			CaptureToken:    captureToken,
			CaptureCAPath:   captureCAPath,
			TaskDNS:         taskDNS,
		},
	}
	return config, nil
}

func envOrDefault(name, fallback string) string {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback
	}
	return value
}
