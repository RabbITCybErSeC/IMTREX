package rawcap

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const rawCaptureSchema = `
CREATE TABLE IF NOT EXISTS raw_tcp_streams (
  id TEXT PRIMARY KEY,
  ts INTEGER NOT NULL,
  task_id TEXT NOT NULL DEFAULT '',
  src TEXT NOT NULL,
  dst TEXT NOT NULL,
  bytes_up INTEGER NOT NULL DEFAULT 0,
  bytes_down INTEGER NOT NULL DEFAULT 0,
  preview_up TEXT NOT NULL DEFAULT '',
  preview_down TEXT NOT NULL DEFAULT '',
  blob_ref TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_raw_tcp_streams_ts ON raw_tcp_streams(ts DESC);
CREATE TABLE IF NOT EXISTS raw_udp_datagrams (
  id TEXT PRIMARY KEY,
  ts INTEGER NOT NULL,
  task_id TEXT NOT NULL DEFAULT '',
  src TEXT NOT NULL,
  dst TEXT NOT NULL,
  size INTEGER NOT NULL DEFAULT 0,
  preview TEXT NOT NULL DEFAULT '',
  blob_ref TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_raw_udp_datagrams_ts ON raw_udp_datagrams(ts DESC);
`

var errUnsupportedAddressType = errors.New("unsupported SOCKS5 address type")

type udpAssociation struct {
	server             *Server
	clientConnection   *net.UDPConn
	upstreamConnection *net.UDPConn
	mu                 sync.Mutex
	clientPin          *net.UDPAddr
	clientAddress      *net.UDPAddr
	datagramCount      int
	byteCount          int64
}

type captureWriter struct {
	destination net.Conn
	timeout     time.Duration
	limit       int
	captured    []byte
	total       int64
}

type idleReader struct {
	connection net.Conn
	timeout    time.Duration
}

func OpenStore(database *sql.DB, blobDir string) (*Store, error) {
	if database == nil {
		return nil, errors.New("raw capture store requires a SQLite database")
	}
	blobDir = strings.TrimSpace(blobDir)
	if blobDir == "" {
		return nil, errors.New("raw capture store requires a blob directory")
	}
	if err := os.MkdirAll(filepath.Join(blobDir, "sha256"), 0o700); err != nil {
		return nil, fmt.Errorf("create raw capture blob directory: %w", err)
	}
	if _, err := database.Exec(rawCaptureSchema); err != nil {
		return nil, fmt.Errorf("initialize raw capture schema: %w", err)
	}
	return &Store{DB: database, BlobDir: blobDir}, nil
}

func (store *Store) BlobPath(reference string) (string, error) {
	if store == nil || strings.TrimSpace(store.BlobDir) == "" {
		return "", errors.New("raw capture blob directory is not configured")
	}
	if len(reference) != sha256.Size*2 {
		return "", errors.New("invalid raw capture blob reference")
	}
	if _, err := hex.DecodeString(reference); err != nil {
		return "", errors.New("invalid raw capture blob reference")
	}
	return filepath.Join(store.BlobDir, "sha256", reference[:2], reference+".bin"), nil
}

func (store *Store) SaveTCPStream(stream RawTCPStream, upBytes, downBytes []byte) (RawTCPStream, error) {
	if store == nil || store.DB == nil {
		return stream, errors.New("raw capture store is not configured")
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if stream.TS == 0 {
		stream.TS = time.Now().Unix()
	}
	if stream.ID == "" {
		stream.ID = store.newID("tcp")
	}
	if stream.BytesUp == 0 {
		stream.BytesUp = int64(len(upBytes))
	}
	if stream.BytesDown == 0 {
		stream.BytesDown = int64(len(downBytes))
	}
	stream.PreviewUp = previewText(upBytes, maxPreviewBytes)
	stream.PreviewDown = previewText(downBytes, maxPreviewBytes)
	combined := make([]byte, 0, len(upBytes)+len(downBytes))
	combined = append(combined, upBytes...)
	combined = append(combined, downBytes...)
	if len(combined) > 0 {
		reference, err := store.writeBlobLocked(combined)
		if err != nil {
			return stream, err
		}
		stream.BlobRef = reference
	}
	_, err := store.DB.Exec(`INSERT INTO raw_tcp_streams(id,ts,task_id,src,dst,bytes_up,bytes_down,preview_up,preview_down,blob_ref)
VALUES(?,?,?,?,?,?,?,?,?,?)`,
		stream.ID, stream.TS, stream.TaskID, stream.Src, stream.Dst, stream.BytesUp, stream.BytesDown,
		stream.PreviewUp, stream.PreviewDown, stream.BlobRef)
	if err != nil {
		return stream, fmt.Errorf("store raw TCP stream: %w", err)
	}
	return stream, nil
}

func (store *Store) SaveUDPDatagram(datagram RawUDPDatagram, payload []byte) (RawUDPDatagram, error) {
	if store == nil || store.DB == nil {
		return datagram, errors.New("raw capture store is not configured")
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if datagram.TS == 0 {
		datagram.TS = time.Now().Unix()
	}
	if datagram.ID == "" {
		datagram.ID = store.newID("udp")
	}
	if datagram.Size == 0 {
		datagram.Size = len(payload)
	}
	datagram.Preview = previewText(payload, maxPreviewBytes)
	if len(payload) > 0 {
		reference, err := store.writeBlobLocked(payload)
		if err != nil {
			return datagram, err
		}
		datagram.BlobRef = reference
	}
	_, err := store.DB.Exec(`INSERT INTO raw_udp_datagrams(id,ts,task_id,src,dst,size,preview,blob_ref)
VALUES(?,?,?,?,?,?,?,?)`,
		datagram.ID, datagram.TS, datagram.TaskID, datagram.Src, datagram.Dst, datagram.Size, datagram.Preview, datagram.BlobRef)
	if err != nil {
		return datagram, fmt.Errorf("store raw UDP datagram: %w", err)
	}
	return datagram, nil
}

func (store *Store) writeBlobLocked(data []byte) (string, error) {
	sum := sha256.Sum256(data)
	reference := hex.EncodeToString(sum[:])
	directory := filepath.Join(store.BlobDir, "sha256", reference[:2])
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return "", fmt.Errorf("create raw capture blob directory: %w", err)
	}
	path := filepath.Join(directory, reference+".bin")
	if _, err := os.Stat(path); err == nil {
		if chmodErr := os.Chmod(path, 0o600); chmodErr != nil {
			return "", fmt.Errorf("tighten raw capture blob permissions: %w", chmodErr)
		}
		return reference, nil
	}
	temp, err := os.CreateTemp(directory, ".rawcap-*")
	if err != nil {
		return "", fmt.Errorf("create raw capture temp blob: %w", err)
	}
	tempPath := temp.Name()
	cleanup := func() {
		_ = temp.Close()
		_ = os.Remove(tempPath)
	}
	if err := temp.Chmod(0o600); err != nil {
		cleanup()
		return "", fmt.Errorf("set raw capture temp blob permissions: %w", err)
	}
	if _, err := temp.Write(data); err != nil {
		cleanup()
		return "", fmt.Errorf("write raw capture temp blob: %w", err)
	}
	if err := temp.Close(); err != nil {
		_ = os.Remove(tempPath)
		return "", fmt.Errorf("close raw capture temp blob: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		_ = os.Remove(tempPath)
		return "", fmt.Errorf("publish raw capture blob: %w", err)
	}
	return reference, nil
}

func (store *Store) newID(prefix string) string {
	return fmt.Sprintf("%s-%d-%d", prefix, time.Now().UnixNano(), store.seq.Add(1))
}

func previewText(data []byte, limit int) string {
	if len(data) == 0 {
		return ""
	}
	if limit <= 0 {
		limit = maxPreviewBytes
	}
	truncated := data
	if len(truncated) > limit {
		truncated = truncated[:limit]
	}
	for len(truncated) > 0 {
		lastRune, size := utf8.DecodeLastRune(truncated)
		if lastRune == utf8.RuneError && size == 1 {
			truncated = truncated[:len(truncated)-1]
			continue
		}
		break
	}
	return strings.ToValidUTF8(string(truncated), "?")
}

func LoadConfigFromEnv() Config {
	config := Config{
		RecordingEnabled:      true,
		SOCKS5Enabled:         envEnabled(EnvSOCKS5Enabled),
		SOCKS5UDPEnabled:      envEnabled(EnvSOCKS5UDPEnabled),
		SOCKS5Addr:            envOrDefault(EnvSOCKS5Addr, DefaultSOCKS5Addr),
		TransparentTCPEnabled: envEnabled(EnvTransparentTCPEnabled),
		TransparentTCPAddr:    envOrDefault(EnvTransparentTCPAddr, DefaultTransparentTCPAddr),
	}
	return config.withDefaults()
}

func (config Config) withDefaults() Config {
	if strings.TrimSpace(config.SOCKS5Addr) == "" {
		config.SOCKS5Addr = DefaultSOCKS5Addr
	}
	if strings.TrimSpace(config.TransparentTCPAddr) == "" {
		config.TransparentTCPAddr = DefaultTransparentTCPAddr
	}
	if config.MaxCaptureBytes <= 0 {
		config.MaxCaptureBytes = DefaultMaxCaptureBytes
	}
	if config.MaxDatagramBytes <= 0 {
		config.MaxDatagramBytes = DefaultMaxDatagramBytes
	}
	if config.MaxConcurrent <= 0 {
		config.MaxConcurrent = DefaultMaxConcurrent
	}
	if config.HandshakeTimeout <= 0 {
		config.HandshakeTimeout = DefaultHandshakeTimeout
	}
	if config.IdleTimeout <= 0 {
		config.IdleTimeout = DefaultIdleTimeout
	}
	if config.MaxUDPAssociations <= 0 {
		config.MaxUDPAssociations = DefaultMaxUDPAssociations
	}
	if config.MaxUDPDatagrams <= 0 {
		config.MaxUDPDatagrams = DefaultMaxUDPDatagrams
	}
	if config.MaxUDPBytes <= 0 {
		config.MaxUDPBytes = DefaultMaxUDPBytes
	}
	config.SOCKS5Addr = normalizeListenAddress(config.SOCKS5Addr, DefaultSOCKS5Addr)
	config.TransparentTCPAddr = normalizeListenAddress(config.TransparentTCPAddr, DefaultTransparentTCPAddr)
	config.PaceToken = strings.TrimSpace(config.PaceToken)
	return config
}

func normalizeListenAddress(value, fallback string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		trimmed = fallback
	}
	host, port, err := net.SplitHostPort(trimmed)
	if err == nil && host == "" {
		return net.JoinHostPort("127.0.0.1", port)
	}
	return trimmed
}

func envEnabled(name string) bool {
	return strings.TrimSpace(os.Getenv(name)) == "1"
}

func envOrDefault(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

func isLoopbackAddress(address net.Addr) bool {
	if address == nil {
		return false
	}
	host, _, err := net.SplitHostPort(address.String())
	if err != nil {
		host = address.String()
	}
	if zoneIndex := strings.LastIndex(host, "%"); zoneIndex >= 0 {
		host = host[:zoneIndex]
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func Start(ctx context.Context, config Config, store *Store) (*Server, error) {
	config = config.withDefaults()
	if config.RecordingEnabled && (config.SOCKS5Enabled || config.TransparentTCPEnabled) && store == nil {
		return nil, errors.New("raw capture store is required when listeners are enabled")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	serverContext, cancel := context.WithCancel(ctx)
	server := &Server{
		config:   config,
		store:    store,
		ctx:      serverContext,
		cancel:   cancel,
		slots:    make(chan struct{}, config.MaxConcurrent),
		udpSlots: make(chan struct{}, config.MaxUDPAssociations),
	}
	if config.RecordingEnabled && config.SOCKS5Enabled {
		listener, err := net.Listen("tcp", config.SOCKS5Addr)
		if err != nil {
			cancel()
			return nil, fmt.Errorf("listen SOCKS5 %s: %w", config.SOCKS5Addr, err)
		}
		server.socksListener = listener
		server.waitGroup.Add(1)
		go server.serveSOCKS5(listener)
	}
	if config.RecordingEnabled && config.TransparentTCPEnabled {
		listener, err := listenTransparentTCP(config.TransparentTCPAddr)
		if err != nil {
			_ = server.Close()
			return nil, fmt.Errorf("listen transparent TCP %s: %w", config.TransparentTCPAddr, err)
		}
		server.transparentListener = listener
		server.waitGroup.Add(1)
		go server.serveTransparentTCP(listener)
	}
	return server, nil
}

func (server *Server) Close() error {
	if server == nil {
		return nil
	}
	server.closeOnce.Do(func() {
		if server.cancel != nil {
			server.cancel()
		}
		if server.socksListener != nil {
			_ = server.socksListener.Close()
		}
		if server.transparentListener != nil {
			_ = server.transparentListener.Close()
		}
	})
	server.waitGroup.Wait()
	return nil
}

func (server *Server) SOCKS5Addr() net.Addr {
	if server == nil || server.socksListener == nil {
		return nil
	}
	return server.socksListener.Addr()
}

func (server *Server) TransparentAddr() net.Addr {
	if server == nil || server.transparentListener == nil {
		return nil
	}
	return server.transparentListener.Addr()
}

func (server *Server) acquireSlot(ctx context.Context) bool {
	select {
	case server.slots <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (server *Server) releaseSlot() {
	<-server.slots
}

func (server *Server) acquireUDPAssociation() bool {
	select {
	case server.udpSlots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (server *Server) releaseUDPAssociation() {
	<-server.udpSlots
}

func (server *Server) authorize(ctx context.Context, network, address string) error {
	if server.config.Policy == nil {
		return nil
	}
	if err := server.config.Policy(ctx, network, address); err != nil {
		return fmt.Errorf("%w: %v", ErrTargetDenied, err)
	}
	return nil
}

func (server *Server) acquireEgress(ctx context.Context, address string) (func(), error) {
	if server.config.AcquireEgress == nil {
		return func() {}, nil
	}
	release, err := server.config.AcquireEgress(ctx, address)
	if err != nil {
		return nil, err
	}
	if release == nil {
		return func() {}, nil
	}
	return release, nil
}

func (server *Server) dial(ctx context.Context, network, address string) (net.Conn, error) {
	if server.config.DialContext != nil {
		return server.config.DialContext(ctx, network, address)
	}
	return (&net.Dialer{}).DialContext(ctx, network, address)
}

func (server *Server) serveSOCKS5(listener net.Listener) {
	defer server.waitGroup.Done()
	for {
		connection, err := listener.Accept()
		if err != nil {
			if server.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		server.waitGroup.Add(1)
		go func() {
			defer server.waitGroup.Done()
			server.handleSOCKS5Connection(connection)
		}()
	}
}

func (server *Server) handleSOCKS5Connection(connection net.Conn) {
	defer connection.Close()
	if !isLoopbackAddress(connection.RemoteAddr()) {
		return
	}
	stopClose := context.AfterFunc(server.ctx, func() { _ = connection.Close() })
	defer stopClose()
	if !server.acquireSlot(server.ctx) {
		return
	}
	defer server.releaseSlot()
	if server.config.HandshakeTimeout > 0 {
		_ = connection.SetDeadline(time.Now().Add(server.config.HandshakeTimeout))
	}
	method, err := server.negotiateSOCKS5Method(connection)
	if err != nil {
		return
	}
	if method == 0x02 {
		if err := server.authenticateSOCKS5(connection); err != nil {
			_ = writeSOCKS5AuthStatus(connection, 0x01)
			return
		}
		if err := writeSOCKS5AuthStatus(connection, 0x00); err != nil {
			return
		}
	}
	command, host, port, err := readSOCKS5Request(connection)
	if err != nil {
		if errors.Is(err, errUnsupportedAddressType) {
			_ = writeSOCKS5Reply(connection, 0x08, nil, 0)
		}
		return
	}
	_ = connection.SetDeadline(time.Time{})
	switch command {
	case 0x01:
		server.handleSOCKS5Connect(connection, host, port)
	case 0x02:
		_ = writeSOCKS5Reply(connection, 0x07, nil, 0)
	case 0x03:
		if !server.config.SOCKS5UDPEnabled {
			_ = writeSOCKS5Reply(connection, 0x07, nil, 0)
			return
		}
		server.handleSOCKS5UDPAssociate(connection, host, port)
	default:
		_ = writeSOCKS5Reply(connection, 0x07, nil, 0)
	}
}

func (server *Server) negotiateSOCKS5Method(connection net.Conn) (byte, error) {
	header := make([]byte, 2)
	if _, err := io.ReadFull(connection, header); err != nil {
		return 0xFF, err
	}
	if header[0] != 0x05 {
		return 0xFF, errors.New("unsupported SOCKS version")
	}
	methodCount := int(header[1])
	if methodCount == 0 {
		return 0xFF, errors.New("empty SOCKS5 method list")
	}
	methods := make([]byte, methodCount)
	if _, err := io.ReadFull(connection, methods); err != nil {
		return 0xFF, err
	}
	offeredNoAuth := false
	offeredUserPass := false
	for _, method := range methods {
		if method == 0x00 {
			offeredNoAuth = true
		}
		if method == 0x02 {
			offeredUserPass = true
		}
	}
	selected := byte(0xFF)
	if server.config.PaceToken != "" && offeredUserPass {
		selected = 0x02
	} else if offeredNoAuth {
		selected = 0x00
	} else if offeredUserPass {
		selected = 0x02
	}
	if _, err := connection.Write([]byte{0x05, selected}); err != nil {
		return 0xFF, err
	}
	if selected == 0xFF {
		return 0xFF, errors.New("no acceptable SOCKS5 authentication method")
	}
	return selected, nil
}

func (server *Server) authenticateSOCKS5(connection net.Conn) error {
	header := make([]byte, 2)
	if _, err := io.ReadFull(connection, header); err != nil {
		return err
	}
	if header[0] != 0x01 {
		return errors.New("unsupported SOCKS5 username/password version")
	}
	username := make([]byte, int(header[1]))
	if _, err := io.ReadFull(connection, username); err != nil {
		return err
	}
	var passwordLength [1]byte
	if _, err := io.ReadFull(connection, passwordLength[:]); err != nil {
		return err
	}
	password := make([]byte, int(passwordLength[0]))
	if _, err := io.ReadFull(connection, password); err != nil {
		return err
	}
	if server.config.PaceToken != "" {
		marker := []byte(server.config.PaceToken)
		if subtle.ConstantTimeCompare(username, marker) != 1 && subtle.ConstantTimeCompare(password, marker) != 1 {
			return errors.New("SOCKS5 pace marker mismatch")
		}
		return nil
	}
	if len(username) == 0 && len(password) == 0 {
		return errors.New("empty SOCKS5 username/password credentials")
	}
	return nil
}

func readSOCKS5Request(connection net.Conn) (byte, string, int, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(connection, header); err != nil {
		return 0, "", 0, err
	}
	if header[0] != 0x05 {
		return 0, "", 0, errors.New("unsupported SOCKS version")
	}
	if header[2] != 0x00 {
		return 0, "", 0, errors.New("invalid SOCKS5 reserved byte")
	}
	host, err := readSOCKS5Host(connection, header[3])
	if err != nil {
		return 0, "", 0, err
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(connection, portBytes); err != nil {
		return 0, "", 0, err
	}
	port := int(binary.BigEndian.Uint16(portBytes))
	return header[1], host, port, nil
}

func readSOCKS5Host(connection io.Reader, addressType byte) (string, error) {
	switch addressType {
	case 0x01:
		raw := make([]byte, 4)
		if _, err := io.ReadFull(connection, raw); err != nil {
			return "", err
		}
		return net.IPv4(raw[0], raw[1], raw[2], raw[3]).String(), nil
	case 0x03:
		var length [1]byte
		if _, err := io.ReadFull(connection, length[:]); err != nil {
			return "", err
		}
		if length[0] == 0 {
			return "", errors.New("empty SOCKS5 domain")
		}
		raw := make([]byte, int(length[0]))
		if _, err := io.ReadFull(connection, raw); err != nil {
			return "", err
		}
		return string(raw), nil
	case 0x04:
		raw := make([]byte, 16)
		if _, err := io.ReadFull(connection, raw); err != nil {
			return "", err
		}
		return net.IP(raw).String(), nil
	default:
		return "", errUnsupportedAddressType
	}
}

func writeSOCKS5Reply(connection io.Writer, reply byte, address net.IP, port int) error {
	rawAddress := []byte{0, 0, 0, 0}
	if ipv4 := address.To4(); ipv4 != nil {
		rawAddress = ipv4
	}
	if port < 0 || port > 65535 {
		port = 0
	}
	message := make([]byte, 10)
	message[0] = 0x05
	message[1] = reply
	message[3] = 0x01
	copy(message[4:8], rawAddress)
	binary.BigEndian.PutUint16(message[8:10], uint16(port))
	_, err := connection.Write(message)
	return err
}

func writeSOCKS5AuthStatus(connection io.Writer, status byte) error {
	_, err := connection.Write([]byte{0x01, status})
	return err
}

func (server *Server) handleSOCKS5Connect(connection net.Conn, host string, port int) {
	if port < 1 || port > 65535 {
		_ = writeSOCKS5Reply(connection, 0x01, nil, 0)
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(port))
	if err := server.authorize(server.ctx, "tcp", target); err != nil {
		_ = writeSOCKS5Reply(connection, 0x02, nil, 0)
		return
	}
	release, err := server.acquireEgress(server.ctx, target)
	if err != nil {
		_ = writeSOCKS5Reply(connection, 0x02, nil, 0)
		return
	}
	defer release()
	dialContext, cancel := context.WithTimeout(server.ctx, server.config.HandshakeTimeout)
	defer cancel()
	upstream, err := server.dial(dialContext, "tcp", target)
	if err != nil {
		_ = writeSOCKS5Reply(connection, 0x05, nil, 0)
		return
	}
	defer upstream.Close()
	if err := writeSOCKS5Reply(connection, 0x00, nil, 0); err != nil {
		return
	}
	server.relayTCP(server.ctx, connection, upstream, connection.RemoteAddr().String(), target)
}

func (server *Server) handleSOCKS5UDPAssociate(connection net.Conn, requestHost string, requestPort int) {
	if !server.acquireUDPAssociation() {
		_ = writeSOCKS5Reply(connection, 0x01, nil, 0)
		return
	}
	defer server.releaseUDPAssociation()
	clientConnection, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = writeSOCKS5Reply(connection, 0x01, nil, 0)
		return
	}
	defer clientConnection.Close()
	upstreamConnection, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		_ = writeSOCKS5Reply(connection, 0x01, nil, 0)
		return
	}
	defer upstreamConnection.Close()
	localAddress, ok := clientConnection.LocalAddr().(*net.UDPAddr)
	if !ok {
		_ = writeSOCKS5Reply(connection, 0x01, nil, 0)
		return
	}
	if err := writeSOCKS5Reply(connection, 0x00, localAddress.IP, localAddress.Port); err != nil {
		return
	}
	association := &udpAssociation{
		server:             server,
		clientConnection:   clientConnection,
		upstreamConnection: upstreamConnection,
		clientPin:          parseUDPPin(requestHost, requestPort),
	}
	association.serve(connection)
}

func (association *udpAssociation) serve(controlConnection net.Conn) {
	ctx, cancel := context.WithCancel(association.server.ctx)
	defer cancel()
	stopClose := context.AfterFunc(ctx, func() {
		_ = controlConnection.Close()
		_ = association.clientConnection.Close()
		_ = association.upstreamConnection.Close()
	})
	defer stopClose()
	var waitGroup sync.WaitGroup
	waitGroup.Add(3)
	go func() {
		defer waitGroup.Done()
		association.relayClientToTarget(ctx)
		cancel()
	}()
	go func() {
		defer waitGroup.Done()
		association.relayTargetToClient(ctx)
		cancel()
	}()
	go func() {
		defer waitGroup.Done()
		buffer := make([]byte, 1)
		for {
			if _, err := controlConnection.Read(buffer); err != nil {
				cancel()
				return
			}
		}
	}()
	waitGroup.Wait()
}

func (association *udpAssociation) relayClientToTarget(ctx context.Context) {
	server := association.server
	config := server.config
	packet := make([]byte, maxSOCKS5PacketSize)
	for {
		if ctx.Err() != nil {
			return
		}
		if config.IdleTimeout > 0 {
			_ = association.clientConnection.SetReadDeadline(time.Now().Add(config.IdleTimeout))
		}
		count, clientAddress, err := association.clientConnection.ReadFromUDP(packet)
		if err != nil {
			return
		}
		if !association.acceptClientAddress(clientAddress) {
			continue
		}
		destination, payload, ok := parseSOCKS5UDPPacket(packet[:count])
		if !ok {
			continue
		}
		if len(payload) > config.MaxDatagramBytes {
			continue
		}
		targetAddress := destination.String()
		if err := server.authorize(ctx, "udp", targetAddress); err != nil {
			continue
		}
		if !association.reserveDatagram(len(payload)) {
			continue
		}
		release, err := server.acquireEgress(ctx, targetAddress)
		if err != nil {
			continue
		}
		_, writeErr := association.upstreamConnection.WriteToUDP(payload, destination)
		release()
		if writeErr != nil {
			continue
		}
		association.record(clientAddress.String(), targetAddress, payload)
	}
}

func (association *udpAssociation) relayTargetToClient(ctx context.Context) {
	config := association.server.config
	packet := make([]byte, maxSOCKS5PacketSize)
	for {
		if ctx.Err() != nil {
			return
		}
		if config.IdleTimeout > 0 {
			_ = association.upstreamConnection.SetReadDeadline(time.Now().Add(config.IdleTimeout))
		}
		count, remoteAddress, err := association.upstreamConnection.ReadFromUDP(packet)
		if err != nil {
			return
		}
		clientAddress := association.clientEndpoint()
		if clientAddress == nil {
			continue
		}
		payload := packet[:count]
		if len(payload) > config.MaxDatagramBytes {
			continue
		}
		if !association.reserveDatagram(len(payload)) {
			continue
		}
		encoded, ok := encodeSOCKS5UDPPacket(remoteAddress, payload)
		if !ok {
			continue
		}
		if _, err := association.clientConnection.WriteToUDP(encoded, clientAddress); err != nil {
			continue
		}
		association.record(remoteAddress.String(), clientAddress.String(), payload)
	}
}

func (association *udpAssociation) acceptClientAddress(address *net.UDPAddr) bool {
	association.mu.Lock()
	defer association.mu.Unlock()
	if association.clientAddress == nil {
		if association.clientPin != nil && !udpEndpointMatches(association.clientPin, address) {
			return false
		}
		association.clientAddress = cloneUDPAddress(address)
		return true
	}
	return udpEndpointMatches(association.clientAddress, address)
}

func (association *udpAssociation) clientEndpoint() *net.UDPAddr {
	association.mu.Lock()
	defer association.mu.Unlock()
	if association.clientAddress == nil {
		return nil
	}
	return cloneUDPAddress(association.clientAddress)
}

func (association *udpAssociation) reserveDatagram(size int) bool {
	association.mu.Lock()
	defer association.mu.Unlock()
	config := association.server.config
	if config.MaxUDPDatagrams > 0 && association.datagramCount >= config.MaxUDPDatagrams {
		return false
	}
	if config.MaxUDPBytes > 0 && association.byteCount+int64(size) > config.MaxUDPBytes {
		return false
	}
	association.datagramCount++
	association.byteCount += int64(size)
	return true
}

func (association *udpAssociation) record(source, destination string, payload []byte) {
	store := association.server.store
	if store == nil {
		return
	}
	datagram := RawUDPDatagram{
		TS:     time.Now().Unix(),
		TaskID: association.server.config.TaskID,
		Src:    source,
		Dst:    destination,
	}
	if _, err := store.SaveUDPDatagram(datagram, payload); err != nil {
		log.Printf("[rawcap] save raw UDP datagram: %v", err)
	}
}

func cloneUDPAddress(address *net.UDPAddr) *net.UDPAddr {
	if address == nil {
		return nil
	}
	return &net.UDPAddr{IP: append(net.IP(nil), address.IP...), Port: address.Port, Zone: address.Zone}
}

func udpEndpointMatches(expected, actual *net.UDPAddr) bool {
	if expected == nil || actual == nil {
		return false
	}
	if expected.Port != 0 && expected.Port != actual.Port {
		return false
	}
	if expected.IP != nil && !expected.IP.IsUnspecified() && !expected.IP.Equal(actual.IP) {
		return false
	}
	return true
}

func parseUDPPin(host string, port int) *net.UDPAddr {
	ip := net.ParseIP(host)
	if port <= 0 && (ip == nil || ip.IsUnspecified()) {
		return nil
	}
	return &net.UDPAddr{IP: ip, Port: port}
}

func parseSOCKS5UDPPacket(packet []byte) (*net.UDPAddr, []byte, bool) {
	if len(packet) < 10 {
		return nil, nil, false
	}
	if packet[0] != 0 || packet[1] != 0 || packet[2] != 0 || packet[3] != 0x01 {
		return nil, nil, false
	}
	ip := net.IPv4(packet[4], packet[5], packet[6], packet[7])
	port := int(binary.BigEndian.Uint16(packet[8:10]))
	if port < 1 || port > 65535 {
		return nil, nil, false
	}
	return &net.UDPAddr{IP: ip, Port: port}, packet[10:], true
}

func encodeSOCKS5UDPPacket(source *net.UDPAddr, payload []byte) ([]byte, bool) {
	ipv4 := source.IP.To4()
	if ipv4 == nil || source.Port < 1 || source.Port > 65535 {
		return nil, false
	}
	packet := make([]byte, 10+len(payload))
	packet[3] = 0x01
	copy(packet[4:8], ipv4)
	binary.BigEndian.PutUint16(packet[8:10], uint16(source.Port))
	copy(packet[10:], payload)
	return packet, true
}

func (writer *captureWriter) Write(data []byte) (int, error) {
	if writer.timeout > 0 {
		_ = writer.destination.SetWriteDeadline(time.Now().Add(writer.timeout))
	}
	written, err := writer.destination.Write(data)
	writer.total += int64(written)
	if written > 0 && len(writer.captured) < writer.limit {
		take := written
		if remaining := writer.limit - len(writer.captured); take > remaining {
			take = remaining
		}
		writer.captured = append(writer.captured, data[:take]...)
	}
	return written, err
}

func (reader *idleReader) Read(data []byte) (int, error) {
	if reader.timeout > 0 {
		_ = reader.connection.SetReadDeadline(time.Now().Add(reader.timeout))
	}
	return reader.connection.Read(data)
}

func (server *Server) relayTCP(ctx context.Context, clientConnection, upstreamConnection net.Conn, source, destination string) {
	timeout := server.config.IdleTimeout
	limit := int(server.config.MaxCaptureBytes)
	stopClose := context.AfterFunc(ctx, func() {
		_ = clientConnection.Close()
		_ = upstreamConnection.Close()
	})
	defer stopClose()
	upWriter := &captureWriter{destination: upstreamConnection, timeout: timeout, limit: limit}
	downWriter := &captureWriter{destination: clientConnection, timeout: timeout, limit: limit}
	var waitGroup sync.WaitGroup
	waitGroup.Add(2)
	go func() {
		defer waitGroup.Done()
		_, _ = io.CopyBuffer(upWriter, &idleReader{connection: clientConnection, timeout: timeout}, make([]byte, 32*1024))
		closeWrite(upstreamConnection)
	}()
	go func() {
		defer waitGroup.Done()
		_, _ = io.CopyBuffer(downWriter, &idleReader{connection: upstreamConnection, timeout: timeout}, make([]byte, 32*1024))
		closeWrite(clientConnection)
	}()
	waitGroup.Wait()
	if server.store == nil {
		return
	}
	stream := RawTCPStream{
		TS:        time.Now().Unix(),
		TaskID:    server.config.TaskID,
		Src:       source,
		Dst:       destination,
		BytesUp:   upWriter.total,
		BytesDown: downWriter.total,
	}
	if _, err := server.store.SaveTCPStream(stream, upWriter.captured, downWriter.captured); err != nil {
		log.Printf("[rawcap] save raw TCP stream: %v", err)
	}
}

func closeWrite(connection net.Conn) {
	if writer, ok := connection.(interface{ CloseWrite() error }); ok {
		_ = writer.CloseWrite()
	}
}

func (server *Server) serveTransparentTCP(listener net.Listener) {
	defer server.waitGroup.Done()
	for {
		connection, err := listener.Accept()
		if err != nil {
			if server.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		server.waitGroup.Add(1)
		go func() {
			defer server.waitGroup.Done()
			server.handleTransparentConnection(connection)
		}()
	}
}

func (server *Server) handleTransparentConnection(connection net.Conn) {
	defer connection.Close()
	stopClose := context.AfterFunc(server.ctx, func() { _ = connection.Close() })
	defer stopClose()
	if !server.acquireSlot(server.ctx) {
		return
	}
	defer server.releaseSlot()
	if server.config.HandshakeTimeout > 0 {
		_ = connection.SetDeadline(time.Now().Add(server.config.HandshakeTimeout))
	}
	destination, err := OriginalDestination(connection)
	if err != nil {
		return
	}
	if isSelfRedirect(destination, connection.LocalAddr()) {
		return
	}
	_ = connection.SetDeadline(time.Time{})
	host, portText, err := net.SplitHostPort(destination)
	if err != nil {
		return
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(port))
	if err := server.authorize(server.ctx, "tcp", target); err != nil {
		return
	}
	release, err := server.acquireEgress(server.ctx, target)
	if err != nil {
		return
	}
	defer release()
	dialContext, cancel := context.WithTimeout(server.ctx, server.config.HandshakeTimeout)
	defer cancel()
	upstream, err := server.dial(dialContext, "tcp", target)
	if err != nil {
		return
	}
	defer upstream.Close()
	server.relayTCP(server.ctx, connection, upstream, connection.RemoteAddr().String(), target)
}

func isSelfRedirect(destination string, localAddress net.Addr) bool {
	if localAddress == nil {
		return false
	}
	destinationHost, destinationPort, err := net.SplitHostPort(destination)
	if err != nil {
		return false
	}
	localHost, localPort, err := net.SplitHostPort(localAddress.String())
	if err != nil || destinationPort != localPort {
		return false
	}
	if destinationHost == localHost {
		return true
	}
	if localHost == "" || localHost == "0.0.0.0" || localHost == "::" {
		return true
	}
	destinationIP := net.ParseIP(strings.Trim(destinationHost, "[]"))
	localIP := net.ParseIP(strings.Trim(localHost, "[]"))
	return destinationIP != nil && localIP != nil && destinationIP.Equal(localIP)
}
