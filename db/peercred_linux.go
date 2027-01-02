//go:build linux

package db

import (
	"net"

	"golang.org/x/sys/unix"
)

func peerUID(connection *net.UnixConn) (uint32, error) {
	rawConnection, err := connection.SyscallConn()
	if err != nil {
		return 0, err
	}
	var userID uint32
	var credentialErr error
	if err := rawConnection.Control(func(descriptor uintptr) {
		credentials, err := unix.GetsockoptUcred(int(descriptor), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err != nil {
			credentialErr = err
			return
		}
		userID = credentials.Uid
	}); err != nil {
		return 0, err
	}
	return userID, credentialErr
}
