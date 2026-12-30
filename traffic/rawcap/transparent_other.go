//go:build !linux

package rawcap

import "net"

func OriginalDestination(connection net.Conn) (string, error) {
	return "", ErrUnsupported
}

func listenTransparentTCP(address string) (net.Listener, error) {
	return nil, ErrUnsupported
}
