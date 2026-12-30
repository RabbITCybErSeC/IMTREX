package server

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
)

const allowUnisolatedEnv = "IMTREX_ALLOW_UNISOLATED"

var startupSecretEnvVars = []string{
	"IMTREX_PG_DSN",
	"IMTREX_PG_PASSWORD",
	"ANTHROPIC_API_KEY",
	"OPENAI_API_KEY",
}

// RunIsolationSelfTest tightens transcript/noa trees and verifies that the JWT
// key material and config file are owner-only. It fails closed unless
// IMTREX_ALLOW_UNISOLATED=1 is explicitly set.
func RunIsolationSelfTest(dataDir, keyDir string) error {
	var failures []error
	if dataDir != "" {
		for _, subDir := range []string{"transcripts", "noa"} {
			if err := TightenTreePermissions(dataDir, subDir); err != nil {
				failures = append(failures, fmt.Errorf("%s: %w", subDir, err))
			}
		}
	}
	if keyDir != "" {
		if err := verifyKeyDirectory(keyDir); err != nil {
			failures = append(failures, err)
		}
		if err := verifyOwnerOnly(filepath.Join(keyDir, jwtKeyFilename), false); err != nil {
			failures = append(failures, err)
		}
		if configPath := isolationConfigPath(keyDir); configPath != "" {
			if err := verifyOwnerOnly(configPath, false); err != nil {
				failures = append(failures, err)
			}
		}
	}
	if len(failures) == 0 {
		return nil
	}
	joined := errors.Join(failures...)
	if allowUnisolated() {
		log.Printf("[isolation] IMTREX_ALLOW_UNISOLATED=1: continuing despite: %v", joined)
		return nil
	}
	return joined
}

// scrubStartupSecretEnv removes credentials that were already read into memory so
// child processes and any later diagnostics cannot inherit them.
func scrubStartupSecretEnv() {
	for _, name := range startupSecretEnvVars {
		_ = os.Unsetenv(name)
	}
}

func allowUnisolated() bool {
	return strings.TrimSpace(os.Getenv(allowUnisolatedEnv)) == "1"
}

func isolationConfigPath(keyDir string) string {
	if explicit := strings.TrimSpace(os.Getenv("IMTREX_CONFIG")); explicit != "" {
		if _, err := os.Lstat(explicit); err == nil {
			return explicit
		}
	}
	candidate := filepath.Join(keyDir, "config.json")
	if _, err := os.Lstat(candidate); err == nil {
		return candidate
	}
	return ""
}

func verifyKeyDirectory(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink key directory: %s", path)
	}
	if !info.IsDir() {
		return fmt.Errorf("key dir is not a directory: %s", path)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s permissions %04o are group/world writable", path, info.Mode().Perm())
	}
	return nil
}

func verifyOwnerOnly(path string, directory bool) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink: %s", path)
	}
	if directory && !info.IsDir() {
		return fmt.Errorf("not a directory: %s", path)
	}
	if !directory && !info.Mode().IsRegular() {
		return fmt.Errorf("not a regular file: %s", path)
	}
	maximum := os.FileMode(0o600)
	if directory {
		maximum = 0o700
	}
	if permitted := info.Mode().Perm(); permitted&^maximum != 0 {
		return fmt.Errorf("%s permissions %04o are not owner-only (want at most %04o)", path, permitted, maximum)
	}
	return nil
}
