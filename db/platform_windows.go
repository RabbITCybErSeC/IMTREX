//go:build windows

package db

import (
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/windows"
)

type dataLock struct {
	file       *os.File
	overlapped windows.Overlapped
}

func lockDataDir(path string) (*dataLock, error) {
	file, err := openLockFile(path)
	if err != nil {
		return nil, err
	}
	lock := &dataLock{file: file}
	err = windows.LockFileEx(
		windows.Handle(file.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0,
		1,
		0,
		&lock.overlapped,
	)
	if err != nil {
		file.Close()
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return nil, fmt.Errorf("%s is already held by another process: %w", path, ErrAlreadyLocked)
		}
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	return lock, nil
}

func (lock *dataLock) release() error {
	var errs []error
	if err := windows.UnlockFileEx(windows.Handle(lock.file.Fd()), 0, 1, 0, &lock.overlapped); err != nil {
		errs = append(errs, err)
	}
	if err := lock.file.Close(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Windows CLI maintenance runs strictly offline under .imtrex.lock.
func (store *Store) startAdminSocket() error {
	return nil
}

func (store *Store) closeAdminSocket() error {
	return nil
}

func currentUserID() uint32 {
	return 0
}

func DelegateAdminRequest(pbDataDir string, request AdminRequest, output io.Writer) (AdminResponse, bool, error) {
	return AdminResponse{}, false, nil
}
