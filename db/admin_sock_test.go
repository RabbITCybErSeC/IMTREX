//go:build linux || darwin

package db

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

var testAdminOperations = []AdminOperation{
	AdminBackup,
	AdminResetPassword,
	AdminSuperuserUpsert,
	AdminUserCreate,
	AdminUserDisable,
	AdminUserEnable,
}

func TestAdminSock(t *testing.T) {
	store := OpenTest(t)
	socketPath := AdminSocketPath(store.DataDir())
	info, err := os.Lstat(socketPath)
	if err != nil {
		t.Fatalf("stat admin socket: %v", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("%s is not a socket: %v", socketPath, info.Mode())
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("admin socket mode = %04o, want 0600", info.Mode().Perm())
	}

	var handledMutex sync.Mutex
	handled := make(map[AdminOperation]int)
	for _, operation := range testAdminOperations {
		if err := store.registerAdminHandler(operation, func(request AdminRequest) (AdminResponse, error) {
			handledMutex.Lock()
			handled[operation]++
			handledMutex.Unlock()
			return AdminResponse{OK: true}, nil
		}); err != nil {
			t.Fatalf("registerAdminHandler(%s) error: %v", operation, err)
		}
	}

	for _, operation := range testAdminOperations {
		response := sendAdminTestRequest(t, socketPath, fmt.Sprintf(`{"op":%q,"username":"operator"}`+"\n", operation))
		if !response.OK || response.Error != "" {
			t.Fatalf("operation %s response = %+v, want OK", operation, response)
		}
	}

	response := sendAdminTestRequest(t, socketPath, `{"op":"shell"}`+"\n")
	if response.OK || !strings.Contains(response.Error, ErrAdminOperationDenied.Error()) {
		t.Fatalf("disallowed operation response = %+v, want denied", response)
	}

	response = sendAdminTestRequest(t, socketPath, `{"op":"backup","path":"/tmp/evil"}`+"\n")
	if response.OK || response.Error != ErrAdminInvalidRequest.Error() {
		t.Fatalf("client path response = %+v, want invalid request", response)
	}

	largePayload := fmt.Sprintf(`{"op":"backup","username":%q}`+"\n", strings.Repeat("a", maxAdminRequestBytes))
	response = sendAdminTestRequest(t, socketPath, largePayload)
	if response.OK || response.Error != ErrAdminRequestTooLarge.Error() {
		t.Fatalf("oversized response = %+v, want request too large", response)
	}

	if err := store.registerAdminHandler(AdminOperation("shell"), func(request AdminRequest) (AdminResponse, error) {
		t.Fatal("disallowed handler must not be registered")
		return AdminResponse{}, nil
	}); err == nil {
		t.Fatal("registerAdminHandler(shell) succeeded, want denied")
	}

	originalUID := store.adminAllowedUID.Load()
	store.adminAllowedUID.Store(originalUID + 1)
	response = sendAdminTestRequest(t, socketPath, `{"op":"backup"}`+"\n")
	store.adminAllowedUID.Store(originalUID)
	if response.OK || response.Error != "permission denied" {
		t.Fatalf("wrong peer UID response = %+v, want permission denied", response)
	}

	handledMutex.Lock()
	for _, operation := range testAdminOperations {
		if handled[operation] != 1 {
			t.Fatalf("operation %s handled %d times, want 1", operation, handled[operation])
		}
	}
	if len(handled) != len(testAdminOperations) {
		t.Fatalf("handled operations = %v, want %d entries", handled, len(testAdminOperations))
	}
	handledMutex.Unlock()

	if err := store.Close(); err != nil {
		t.Fatalf("Close() error: %v", err)
	}
	if _, err := os.Lstat(socketPath); err == nil {
		t.Fatalf("admin socket %s still exists after Close", socketPath)
	} else if !os.IsNotExist(err) {
		t.Fatalf("stat closed admin socket: %v", err)
	}
}

func sendAdminTestRequest(t *testing.T, socketPath string, payload string) AdminResponse {
	t.Helper()
	connection, err := net.DialTimeout("unix", socketPath, 2*time.Second)
	if err != nil {
		t.Fatalf("dial admin socket: %v", err)
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set admin socket deadline: %v", err)
	}
	_, _ = connection.Write([]byte(payload))
	var response AdminResponse
	if err := json.NewDecoder(connection).Decode(&response); err != nil {
		t.Fatalf("decode admin response: %v", err)
	}
	return response
}
