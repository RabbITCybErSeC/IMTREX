//go:build linux || darwin

package db

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

func (store *Store) startAdminSocket() error {
	socketPath := AdminSocketPath(store.dataDir)
	if info, err := os.Lstat(socketPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("refuse to replace non-socket path %s", socketPath)
		}
		if err := os.Remove(socketPath); err != nil {
			return fmt.Errorf("remove stale admin socket %s: %w", socketPath, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect admin socket %s: %w", socketPath, err)
	}
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		return fmt.Errorf("listen admin socket %s: %w", socketPath, err)
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		listener.Close()
		return fmt.Errorf("restrict admin socket %s: %w", socketPath, err)
	}
	server := &adminServer{
		listener:   listener,
		path:       socketPath,
		acceptDone: make(chan struct{}),
	}
	store.admin = server
	server.waitGroup.Add(1)
	go store.acceptAdminConnections(server)
	return nil
}

func (store *Store) closeAdminSocket() error {
	server := store.admin
	if server == nil {
		return nil
	}
	store.admin = nil
	var errs []error
	if err := server.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		errs = append(errs, err)
	}
	<-server.acceptDone
	server.waitGroup.Wait()
	if err := os.Remove(server.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (store *Store) acceptAdminConnections(server *adminServer) {
	defer server.waitGroup.Done()
	defer close(server.acceptDone)
	for {
		connection, err := server.listener.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				store.logMessage("[db] admin socket accept error: %v", err)
			}
			return
		}
		server.waitGroup.Add(1)
		go func() {
			defer server.waitGroup.Done()
			store.handleAdminConnection(connection)
		}()
	}
}

func (store *Store) handleAdminConnection(connection net.Conn) {
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(adminRequestTimeout))

	unixConnection, ok := connection.(*net.UnixConn)
	if !ok {
		return
	}
	peerUserID, err := peerUID(unixConnection)
	if err != nil {
		store.logMessage("[db] admin socket peer credentials failed: %v", err)
		return
	}
	if peerUserID != store.adminAllowedUID.Load() {
		writeAdminResponse(connection, AdminResponse{Error: "permission denied"})
		return
	}
	request, err := readAdminRequest(connection)
	if err != nil {
		writeAdminResponse(connection, AdminResponse{Error: err.Error()})
		return
	}
	if request.Operation == AdminBackup {
		_ = connection.SetDeadline(time.Time{})
	} else {
		_ = connection.SetDeadline(time.Now().Add(adminRequestTimeout))
	}
	response := store.dispatchAdminRequest(request)
	if response.Stream != nil {
		defer func() {
			_ = response.Stream.Close()
			if response.Cleanup != nil {
				response.Cleanup()
			}
		}()
		writeAdminResponse(connection, response)
		if _, copyErr := io.Copy(connection, response.Stream); copyErr != nil {
			store.logMessage("[db] admin socket stream error: %v", copyErr)
		}
		return
	}
	writeAdminResponse(connection, response)
}

func readAdminRequest(reader io.Reader) (AdminRequest, error) {
	buffered := bufio.NewReaderSize(reader, 4096)
	var line []byte
	for {
		chunk, err := buffered.ReadSlice('\n')
		if len(line)+len(chunk) > maxAdminRequestBytes {
			return AdminRequest{}, ErrAdminRequestTooLarge
		}
		line = append(line, chunk...)
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) && len(line) > 0 {
			break
		}
		if err != nil {
			return AdminRequest{}, ErrAdminInvalidRequest
		}
	}
	if len(line) == 0 {
		return AdminRequest{}, ErrAdminInvalidRequest
	}
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	var request AdminRequest
	if err := decoder.Decode(&request); err != nil {
		return AdminRequest{}, ErrAdminInvalidRequest
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return AdminRequest{}, ErrAdminInvalidRequest
	}
	if request.Operation == "" {
		return AdminRequest{}, ErrAdminOperationDenied
	}
	return request, nil
}
