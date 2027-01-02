//go:build linux || darwin

package db

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type dataLock struct {
	file *os.File
}

func lockDataDir(path string) (*dataLock, error) {
	file, err := openLockFile(path)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		file.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, fmt.Errorf("%s is already held by another process: %w", path, ErrAlreadyLocked)
		}
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	return &dataLock{file: file}, nil
}

func (lock *dataLock) release() error {
	var errs []error
	if err := unix.Flock(int(lock.file.Fd()), unix.LOCK_UN); err != nil {
		errs = append(errs, err)
	}
	if err := lock.file.Close(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func currentUserID() uint32 {
	return uint32(os.Geteuid())
}

func DelegateAdminRequest(pbDataDir string, request AdminRequest, output io.Writer) (AdminResponse, bool, error) {
	socketPath := AdminSocketPath(pbDataDir)
	info, err := os.Lstat(socketPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return AdminResponse{}, false, nil
		}
		return AdminResponse{}, false, fmt.Errorf("inspect admin socket %s: %w", socketPath, err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return AdminResponse{}, false, nil
	}
	connection, err := net.DialTimeout("unix", socketPath, 2*time.Second)
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT) || errors.Is(err, os.ErrNotExist) {
			return AdminResponse{}, false, nil
		}
		return AdminResponse{}, false, fmt.Errorf("connect admin socket %s: %w", socketPath, err)
	}
	defer connection.Close()
	if request.Operation == AdminBackup {
		_ = connection.SetDeadline(time.Time{})
	} else {
		_ = connection.SetDeadline(time.Now().Add(2 * adminRequestTimeout))
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		return AdminResponse{}, true, err
	}
	if _, err := connection.Write(append(encoded, '\n')); err != nil {
		return AdminResponse{}, true, fmt.Errorf("send admin request: %w", err)
	}
	reader := bufio.NewReader(connection)
	line, err := reader.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return AdminResponse{}, true, fmt.Errorf("read admin response: %w", err)
	}
	var response AdminResponse
	if err := json.Unmarshal(line, &response); err != nil {
		return AdminResponse{}, true, fmt.Errorf("decode admin response: %w", err)
	}
	if !response.OK {
		if response.Error == "" {
			response.Error = "admin operation failed"
		}
		return response, true, errors.New(response.Error)
	}
	if request.Operation == AdminBackup {
		if output == nil {
			output = io.Discard
		}
		if _, err := io.Copy(output, reader); err != nil {
			return response, true, fmt.Errorf("stream backup archive: %w", err)
		}
	}
	return response, true, nil
}
