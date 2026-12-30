//go:build linux

package rawcap

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"syscall"
	"unsafe"
)

const soOriginalDst = 80

func OriginalDestination(connection net.Conn) (string, error) {
	if connection == nil {
		return "", errors.New("connection is nil")
	}
	rawConnection, ok := connection.(syscall.Conn)
	if !ok {
		return "", errors.New("connection does not expose a raw socket")
	}
	rawControl, err := rawConnection.SyscallConn()
	if err != nil {
		return "", err
	}
	var destination string
	var controlErr error
	if err := rawControl.Control(func(fd uintptr) {
		var rawAddress [16]byte
		length := uint32(len(rawAddress))
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(syscall.IPPROTO_IP),
			uintptr(soOriginalDst),
			uintptr(unsafe.Pointer(&rawAddress[0])),
			uintptr(unsafe.Pointer(&length)),
			0,
		)
		if errno != 0 {
			controlErr = fmt.Errorf("getsockopt SO_ORIGINAL_DST: %w", errno)
			return
		}
		if length < 8 {
			controlErr = errors.New("SO_ORIGINAL_DST returned a short address")
			return
		}
		if rawAddress[0] == 0 && rawAddress[1] == byte(syscall.AF_INET) {
			// big-endian host family bytes
		} else if rawAddress[0] != byte(syscall.AF_INET) || rawAddress[1] != 0 {
			controlErr = errors.New("SO_ORIGINAL_DST returned a non-IPv4 address")
			return
		}
		port := int(binary.BigEndian.Uint16(rawAddress[2:4]))
		if port < 1 || port > 65535 {
			controlErr = errors.New("SO_ORIGINAL_DST returned an invalid port")
			return
		}
		ip := net.IPv4(rawAddress[4], rawAddress[5], rawAddress[6], rawAddress[7])
		destination = net.JoinHostPort(ip.String(), strconv.Itoa(port))
	}); err != nil {
		return "", err
	}
	if controlErr != nil {
		return "", controlErr
	}
	if destination == "" {
		return "", errors.New("SO_ORIGINAL_DST returned no destination")
	}
	return destination, nil
}

func listenTransparentTCP(address string) (net.Listener, error) {
	return net.Listen("tcp", address)
}
