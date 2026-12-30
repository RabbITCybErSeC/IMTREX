package rawcap

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

type forgedRemoteConn struct {
	net.Conn
	remote net.Addr
}

func (connection *forgedRemoteConn) RemoteAddr() net.Addr {
	return connection.remote
}

func openTestStore(t *testing.T) (*Store, *sql.DB) {
	t.Helper()
	directory := t.TempDir()
	path := filepath.Join(directory, "index.sqlite")
	database, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = database.Close() })
	store, err := OpenStore(database, filepath.Join(directory, "blobs"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	return store, database
}

func startTestServer(t *testing.T, config Config, store *Store) *Server {
	t.Helper()
	server, err := Start(context.Background(), config, store)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })
	return server
}

func startTCPEchoServer(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				_, _ = io.Copy(connection, connection)
			}()
		}
	}()
	return listener.Addr().String()
}

func startUDPEchoServer(t *testing.T) *net.UDPAddr {
	t.Helper()
	connection, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen UDP echo: %v", err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	go func() {
		buffer := make([]byte, maxSOCKS5PacketSize)
		for {
			count, remote, err := connection.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			_, _ = connection.WriteToUDP(buffer[:count], remote)
		}
	}()
	return connection.LocalAddr().(*net.UDPAddr)
}

func openSOCKS5Control(t *testing.T, address string, methods []byte) (net.Conn, byte) {
	t.Helper()
	connection, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		t.Fatalf("dial SOCKS5: %v", err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	greeting := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := connection.Write(greeting); err != nil {
		t.Fatalf("write SOCKS5 greeting: %v", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(connection, reply); err != nil {
		t.Fatalf("read SOCKS5 method reply: %v", err)
	}
	if reply[0] != 0x05 {
		t.Fatalf("SOCKS5 method reply version = %d", reply[0])
	}
	_ = connection.SetDeadline(time.Time{})
	return connection, reply[1]
}

func sendSOCKS5Request(t *testing.T, connection net.Conn, command byte, host net.IP, port int) []byte {
	t.Helper()
	ipv4 := host.To4()
	if ipv4 == nil {
		t.Fatalf("test request address must be IPv4")
	}
	request := make([]byte, 10)
	request[0] = 0x05
	request[1] = command
	request[3] = 0x01
	copy(request[4:8], ipv4)
	binary.BigEndian.PutUint16(request[8:10], uint16(port))
	if _, err := connection.Write(request); err != nil {
		t.Fatalf("write SOCKS5 request: %v", err)
	}
	_ = connection.SetReadDeadline(time.Now().Add(5 * time.Second))
	reply := make([]byte, 10)
	if _, err := io.ReadFull(connection, reply); err != nil {
		t.Fatalf("read SOCKS5 reply: %v", err)
	}
	_ = connection.SetReadDeadline(time.Time{})
	if reply[0] != 0x05 {
		t.Fatalf("SOCKS5 reply version = %d", reply[0])
	}
	return reply
}

func openUDPAssociation(t *testing.T, socksAddress string) (net.Conn, *net.UDPAddr) {
	t.Helper()
	control, method := openSOCKS5Control(t, socksAddress, []byte{0x00})
	if method != 0x00 {
		t.Fatalf("selected method = %d, want 0", method)
	}
	reply := sendSOCKS5Request(t, control, 0x03, net.IPv4zero, 0)
	if reply[1] != 0x00 {
		t.Fatalf("UDP ASSOCIATE reply = %d, want 0", reply[1])
	}
	relay := &net.UDPAddr{
		IP:   net.IP(append([]byte(nil), reply[4:8]...)),
		Port: int(binary.BigEndian.Uint16(reply[8:10])),
	}
	return control, relay
}

func buildUDPRequest(fragment byte, target *net.UDPAddr, payload []byte) []byte {
	packet := make([]byte, 10+len(payload))
	packet[2] = fragment
	packet[3] = 0x01
	copy(packet[4:8], target.IP.To4())
	binary.BigEndian.PutUint16(packet[8:10], uint16(target.Port))
	copy(packet[10:], payload)
	return packet
}

func parseUDPReply(t *testing.T, packet []byte) (*net.UDPAddr, []byte) {
	t.Helper()
	if len(packet) < 10 {
		t.Fatalf("short UDP reply (%d bytes)", len(packet))
	}
	if packet[0] != 0 || packet[1] != 0 || packet[2] != 0 || packet[3] != 0x01 {
		t.Fatalf("unexpected UDP reply header %v", packet[:4])
	}
	ip := net.IPv4(packet[4], packet[5], packet[6], packet[7])
	port := int(binary.BigEndian.Uint16(packet[8:10]))
	return &net.UDPAddr{IP: ip, Port: port}, append([]byte(nil), packet[10:]...)
}

func waitForCount(t *testing.T, database *sql.DB, query string, args ...any) int {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		var count int
		if err := database.QueryRow(query, args...).Scan(&count); err != nil {
			t.Fatalf("query row count: %v", err)
		}
		if count > 0 {
			return count
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for rows: %s", query)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func waitForCondition(t *testing.T, check func() bool, description string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if check() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", description)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestSOCKS5FlagsOffOpenNoSockets(t *testing.T) {
	for _, name := range []string{EnvSOCKS5Enabled, EnvSOCKS5UDPEnabled, EnvTransparentTCPEnabled, EnvSOCKS5Addr, EnvTransparentTCPAddr} {
		t.Setenv(name, "")
	}
	config := LoadConfigFromEnv()
	if config.SOCKS5Enabled || config.SOCKS5UDPEnabled || config.TransparentTCPEnabled {
		t.Fatalf("env capture flags must default off: %+v", config)
	}
	if config.SOCKS5Addr != DefaultSOCKS5Addr || config.TransparentTCPAddr != DefaultTransparentTCPAddr {
		t.Fatalf("default addresses = %q / %q", config.SOCKS5Addr, config.TransparentTCPAddr)
	}
	server, err := Start(context.Background(), config, nil)
	if err != nil {
		t.Fatalf("Start with flags off: %v", err)
	}
	if server.SOCKS5Addr() != nil || server.TransparentAddr() != nil {
		t.Fatal("capture flags off still opened a listener")
	}
	if err := server.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	zeroServer, err := Start(context.Background(), Config{}, nil)
	if err != nil {
		t.Fatalf("Start zero config: %v", err)
	}
	if zeroServer.SOCKS5Addr() != nil || zeroServer.TransparentAddr() != nil {
		t.Fatal("zero config opened a listener")
	}
	if err := zeroServer.Close(); err != nil {
		t.Fatalf("Close zero config: %v", err)
	}
}

func TestSOCKS5ConfigFromEnv(t *testing.T) {
	t.Setenv(EnvSOCKS5Enabled, "1")
	t.Setenv(EnvSOCKS5UDPEnabled, "1")
	t.Setenv(EnvSOCKS5Addr, "127.0.0.1:19080")
	t.Setenv(EnvTransparentTCPEnabled, "1")
	t.Setenv(EnvTransparentTCPAddr, "127.0.0.1:19081")
	config := LoadConfigFromEnv()
	if !config.SOCKS5Enabled || !config.SOCKS5UDPEnabled || !config.TransparentTCPEnabled {
		t.Fatal("env enable flags were not read")
	}
	if !config.RecordingEnabled {
		t.Fatal("env opt-in config must enable recording gate")
	}
	if config.SOCKS5Addr != "127.0.0.1:19080" || config.TransparentTCPAddr != "127.0.0.1:19081" {
		t.Fatalf("env addresses = %q / %q", config.SOCKS5Addr, config.TransparentTCPAddr)
	}
	t.Setenv(EnvSOCKS5Addr, ":19080")
	if got := LoadConfigFromEnv().SOCKS5Addr; got != "127.0.0.1:19080" {
		t.Fatalf("host-less bind address normalized to %q, want loopback", got)
	}
}

func TestSOCKS5RefusesNonLoopbackPeersForAllMethods(t *testing.T) {
	store, _ := openTestStore(t)
	server := startTestServer(t, Config{
		RecordingEnabled: true,
		SOCKS5Enabled:    true,
		SOCKS5Addr:       "127.0.0.1:0",
	}, store)
	for _, method := range []byte{0x00, 0x02} {
		t.Run(fmt.Sprintf("method-%02x", method), func(t *testing.T) {
			client, serverSide := net.Pipe()
			defer client.Close()
			forged := &forgedRemoteConn{Conn: serverSide, remote: &net.TCPAddr{IP: net.IPv4(10, 11, 12, 13), Port: 40000}}
			done := make(chan struct{})
			go func() {
				server.handleSOCKS5Connection(forged)
				close(done)
			}()
			go func() { _, _ = client.Write([]byte{0x05, 0x01, method}) }()
			_ = client.SetReadDeadline(time.Now().Add(time.Second))
			reply := make([]byte, 2)
			count, err := client.Read(reply)
			if count != 0 || err == nil {
				t.Fatalf("non-loopback peer received %d bytes (err=%v)", count, err)
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("handler did not close non-loopback connection")
			}
		})
	}
}

func TestSOCKS5RejectsBindAndDisabledUDP(t *testing.T) {
	store, _ := openTestStore(t)
	server := startTestServer(t, Config{
		RecordingEnabled: true,
		SOCKS5Enabled:    true,
		SOCKS5Addr:       "127.0.0.1:0",
	}, store)
	address := server.SOCKS5Addr().String()
	connection, method := openSOCKS5Control(t, address, []byte{0x00})
	if method != 0x00 {
		t.Fatalf("selected method = %d, want 0", method)
	}
	reply := sendSOCKS5Request(t, connection, 0x02, net.IPv4(127, 0, 0, 1), 80)
	if reply[1] != 0x07 {
		t.Fatalf("BIND reply = %d, want 7", reply[1])
	}
	udpConnection, method := openSOCKS5Control(t, address, []byte{0x00})
	if method != 0x00 {
		t.Fatalf("selected method = %d, want 0", method)
	}
	udpReply := sendSOCKS5Request(t, udpConnection, 0x03, net.IPv4zero, 0)
	if udpReply[1] != 0x07 {
		t.Fatalf("disabled UDP ASSOCIATE reply = %d, want 7", udpReply[1])
	}
}

func TestSOCKS5UserPassAuthentication(t *testing.T) {
	store, _ := openTestStore(t)
	server := startTestServer(t, Config{
		RecordingEnabled: true,
		SOCKS5Enabled:    true,
		SOCKS5Addr:       "127.0.0.1:0",
		PaceToken:        "pace-marker",
	}, store)
	address := server.SOCKS5Addr().String()
	connection, method := openSOCKS5Control(t, address, []byte{0x00, 0x02})
	if method != 0x02 {
		t.Fatalf("selected method = %d, want 2", method)
	}
	_, _ = connection.Write([]byte{0x01, 0x05, 'w', 'r', 'o', 'n', 'g', 0x03, 'b', 'a', 'd'})
	status := make([]byte, 2)
	if _, err := io.ReadFull(connection, status); err != nil {
		t.Fatalf("read auth status: %v", err)
	}
	if status[0] != 0x01 || status[1] == 0x00 {
		t.Fatalf("wrong pace token status = %v", status)
	}
	valid, method := openSOCKS5Control(t, address, []byte{0x00, 0x02})
	if method != 0x02 {
		t.Fatalf("selected method = %d, want 2", method)
	}
	auth := append([]byte{0x01, byte(len("pace-marker"))}, []byte("pace-marker")...)
	auth = append(auth, 0x01, 'x')
	if _, err := valid.Write(auth); err != nil {
		t.Fatalf("write valid auth: %v", err)
	}
	if _, err := io.ReadFull(valid, status); err != nil {
		t.Fatalf("read valid auth status: %v", err)
	}
	if status[0] != 0x01 || status[1] != 0x00 {
		t.Fatalf("valid pace token status = %v", status)
	}
	reply := sendSOCKS5Request(t, valid, 0x02, net.IPv4(127, 0, 0, 1), 80)
	if reply[1] != 0x07 {
		t.Fatalf("BIND reply after auth = %d, want 7", reply[1])
	}
}

func TestSOCKS5DeniedTCPDestinationIsNotDialed(t *testing.T) {
	store, _ := openTestStore(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	defer listener.Close()
	var accepted atomic.Int32
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = connection.Close()
		}
	}()
	targetAddress := listener.Addr().String()
	var callsMu sync.Mutex
	var calls []string
	server := startTestServer(t, Config{
		RecordingEnabled: true,
		SOCKS5Enabled:    true,
		SOCKS5Addr:       "127.0.0.1:0",
		Policy: func(ctx context.Context, network, address string) error {
			callsMu.Lock()
			calls = append(calls, network+" "+address)
			callsMu.Unlock()
			return errors.New("destination blocked")
		},
	}, store)
	connection, method := openSOCKS5Control(t, server.SOCKS5Addr().String(), []byte{0x00})
	if method != 0x00 {
		t.Fatalf("selected method = %d, want 0", method)
	}
	host, portText, err := net.SplitHostPort(targetAddress)
	if err != nil {
		t.Fatalf("split target address: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse target port: %v", err)
	}
	reply := sendSOCKS5Request(t, connection, 0x01, net.ParseIP(host), port)
	if reply[1] != 0x02 {
		t.Fatalf("denied CONNECT reply = %d, want 2", reply[1])
	}
	time.Sleep(100 * time.Millisecond)
	if accepted.Load() != 0 {
		t.Fatalf("denied target accepted %d connections", accepted.Load())
	}
	callsMu.Lock()
	defer callsMu.Unlock()
	found := false
	for _, call := range calls {
		if call == "tcp "+targetAddress {
			found = true
		}
	}
	if !found {
		t.Fatalf("policy calls = %v, want policy check for tcp %s", calls, targetAddress)
	}
}

func TestSOCKS5ConnectRelaysAndRecordsRawStream(t *testing.T) {
	store, database := openTestStore(t)
	echoAddress := startTCPEchoServer(t)
	var policyMu sync.Mutex
	var policyCalls []string
	var egressMu sync.Mutex
	var egressCalls []string
	var releases atomic.Int32
	server := startTestServer(t, Config{
		RecordingEnabled: true,
		TaskID:           "task-tcp",
		SOCKS5Enabled:    true,
		SOCKS5Addr:       "127.0.0.1:0",
		MaxCaptureBytes:  16,
		Policy: func(ctx context.Context, network, address string) error {
			policyMu.Lock()
			policyCalls = append(policyCalls, network+" "+address)
			policyMu.Unlock()
			return nil
		},
		AcquireEgress: func(ctx context.Context, address string) (func(), error) {
			egressMu.Lock()
			egressCalls = append(egressCalls, address)
			egressMu.Unlock()
			return func() { releases.Add(1) }, nil
		},
	}, store)
	connection, method := openSOCKS5Control(t, server.SOCKS5Addr().String(), []byte{0x00})
	if method != 0x00 {
		t.Fatalf("selected method = %d, want 0", method)
	}
	host, portText, err := net.SplitHostPort(echoAddress)
	if err != nil {
		t.Fatalf("split echo address: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse echo port: %v", err)
	}
	reply := sendSOCKS5Request(t, connection, 0x01, net.ParseIP(host), port)
	if reply[1] != 0x00 {
		t.Fatalf("CONNECT reply = %d, want 0", reply[1])
	}
	payload := strings.Repeat("A", 100)
	if _, err := connection.Write([]byte(payload)); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	echoed := make([]byte, len(payload))
	_ = connection.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(connection, echoed); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(echoed) != payload {
		t.Fatalf("echo mismatch: %d bytes", len(echoed))
	}
	if tcpConnection, ok := connection.(*net.TCPConn); ok {
		_ = tcpConnection.CloseWrite()
	}
	_ = connection.Close()
	waitForCount(t, database, `SELECT count(*) FROM raw_tcp_streams WHERE task_id = ?`, "task-tcp")
	var src, dst, previewUp, previewDown, blobRef string
	var bytesUp, bytesDown int64
	if err := database.QueryRow(`SELECT src, dst, bytes_up, bytes_down, preview_up, preview_down, blob_ref FROM raw_tcp_streams WHERE task_id = ?`, "task-tcp").Scan(&src, &dst, &bytesUp, &bytesDown, &previewUp, &previewDown, &blobRef); err != nil {
		t.Fatalf("query TCP stream: %v", err)
	}
	if dst != echoAddress {
		t.Fatalf("stream dst = %q, want %q", dst, echoAddress)
	}
	if src == "" {
		t.Fatal("stream src is empty")
	}
	if bytesUp != int64(len(payload)) || bytesDown != int64(len(payload)) {
		t.Fatalf("stream bytes up/down = %d/%d, want %d", bytesUp, bytesDown, len(payload))
	}
	truncated := strings.Repeat("A", 16)
	if previewUp != truncated || previewDown != truncated {
		t.Fatalf("stream previews = %q / %q", previewUp, previewDown)
	}
	path, err := store.BlobPath(blobRef)
	if err != nil {
		t.Fatalf("BlobPath: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat TCP blob: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("TCP blob mode = %o, want 600", info.Mode().Perm())
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read TCP blob: %v", err)
	}
	if len(content) != 32 {
		t.Fatalf("captured TCP blob length = %d, want 32", len(content))
	}
	policyMu.Lock()
	foundPolicy := false
	for _, call := range policyCalls {
		if call == "tcp "+echoAddress {
			foundPolicy = true
		}
	}
	policyMu.Unlock()
	if !foundPolicy {
		t.Fatal("policy was not checked before dialing TCP target")
	}
	egressMu.Lock()
	foundEgress := false
	for _, call := range egressCalls {
		if call == echoAddress {
			foundEgress = true
		}
	}
	egressMu.Unlock()
	if !foundEgress {
		t.Fatal("egress governor was not acquired for TCP target")
	}
	waitForCondition(t, func() bool { return releases.Load() > 0 }, "egress release")
}

func TestSOCKS5UDPAssociateForwardsAndRecords(t *testing.T) {
	store, database := openTestStore(t)
	echoAddress := startUDPEchoServer(t)
	server := startTestServer(t, Config{
		RecordingEnabled: true,
		TaskID:           "task-udp",
		SOCKS5Enabled:    true,
		SOCKS5UDPEnabled: true,
		SOCKS5Addr:       "127.0.0.1:0",
	}, store)
	control, relayAddress := openUDPAssociation(t, server.SOCKS5Addr().String())
	defer control.Close()
	if !relayAddress.IP.IsLoopback() {
		t.Fatalf("UDP relay address %s is not loopback", relayAddress)
	}
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen UDP client: %v", err)
	}
	defer client.Close()
	payload := []byte("udp-payload")
	if _, err := client.WriteToUDP(buildUDPRequest(0, echoAddress, payload), relayAddress); err != nil {
		t.Fatalf("write UDP request: %v", err)
	}
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	buffer := make([]byte, maxSOCKS5PacketSize)
	count, _, err := client.ReadFromUDP(buffer)
	if err != nil {
		t.Fatalf("read UDP reply: %v", err)
	}
	source, responsePayload := parseUDPReply(t, buffer[:count])
	if source.String() != echoAddress.String() {
		t.Fatalf("UDP reply source = %s, want %s", source, echoAddress)
	}
	if string(responsePayload) != string(payload) {
		t.Fatalf("UDP reply payload = %q, want %q", responsePayload, payload)
	}
	waitForCount(t, database, `SELECT count(*) FROM raw_udp_datagrams WHERE task_id = ? AND dst = ? AND preview = ?`,
		"task-udp", echoAddress.String(), "udp-payload")
	var src, dst, preview, blobRef string
	var size int
	if err := database.QueryRow(`SELECT src, dst, size, preview, blob_ref FROM raw_udp_datagrams WHERE task_id = ? AND dst = ? AND preview = ?`,
		"task-udp", echoAddress.String(), "udp-payload").Scan(&src, &dst, &size, &preview, &blobRef); err != nil {
		t.Fatalf("query UDP datagram: %v", err)
	}
	if src == "" {
		t.Fatal("UDP datagram src is empty")
	}
	if size != len(payload) || preview != string(payload) {
		t.Fatalf("UDP datagram size/preview = %d/%q", size, preview)
	}
	path, err := store.BlobPath(blobRef)
	if err != nil {
		t.Fatalf("BlobPath: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat UDP blob: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("UDP blob mode = %o, want 600", info.Mode().Perm())
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read UDP blob: %v", err)
	}
	if string(content) != string(payload) {
		t.Fatalf("UDP blob content = %q, want %q", content, payload)
	}
}

func TestSOCKS5UDPDropsFragmentedAndDeniedDatagrams(t *testing.T) {
	store, database := openTestStore(t)
	target, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen UDP target: %v", err)
	}
	defer target.Close()
	received := make(chan []byte, 4)
	go func() {
		buffer := make([]byte, maxSOCKS5PacketSize)
		for {
			count, _, err := target.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			copied := append([]byte(nil), buffer[:count]...)
			select {
			case received <- copied:
			default:
			}
		}
	}()
	targetAddress := target.LocalAddr().(*net.UDPAddr)
	var policyMu sync.Mutex
	policyCalls := 0
	server := startTestServer(t, Config{
		RecordingEnabled: true,
		TaskID:           "task-udp-deny",
		SOCKS5Enabled:    true,
		SOCKS5UDPEnabled: true,
		SOCKS5Addr:       "127.0.0.1:0",
		Policy: func(ctx context.Context, network, address string) error {
			policyMu.Lock()
			policyCalls++
			policyMu.Unlock()
			return errors.New("denied")
		},
	}, store)
	control, relayAddress := openUDPAssociation(t, server.SOCKS5Addr().String())
	defer control.Close()
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen UDP client: %v", err)
	}
	defer client.Close()
	if _, err := client.WriteToUDP(buildUDPRequest(1, targetAddress, []byte("fragmented")), relayAddress); err != nil {
		t.Fatalf("write fragmented packet: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	select {
	case packet := <-received:
		t.Fatalf("target received fragmented datagram %q", packet)
	default:
	}
	policyMu.Lock()
	callsAfterFragment := policyCalls
	policyMu.Unlock()
	if callsAfterFragment != 0 {
		t.Fatalf("policy called %d times for fragmented datagram", callsAfterFragment)
	}
	if _, err := client.WriteToUDP(buildUDPRequest(0, targetAddress, []byte("denied")), relayAddress); err != nil {
		t.Fatalf("write denied packet: %v", err)
	}
	waitForCondition(t, func() bool {
		policyMu.Lock()
		defer policyMu.Unlock()
		return policyCalls > 0
	}, "policy check for denied datagram")
	time.Sleep(100 * time.Millisecond)
	select {
	case packet := <-received:
		t.Fatalf("target received denied datagram %q", packet)
	default:
	}
	var stored int
	if err := database.QueryRow(`SELECT count(*) FROM raw_udp_datagrams WHERE task_id = ?`, "task-udp-deny").Scan(&stored); err != nil {
		t.Fatalf("query denied datagrams: %v", err)
	}
	if stored != 0 {
		t.Fatalf("denied datagrams stored = %d, want 0", stored)
	}
}

func TestRawStreamStoreWritesOwnerOnlyAtomicBlobs(t *testing.T) {
	store, database := openTestStore(t)
	up := []byte("upload-bytes")
	down := []byte("download-bytes")
	stream, err := store.SaveTCPStream(RawTCPStream{
		TaskID: "task-store",
		Src:    "127.0.0.1:1111",
		Dst:    "127.0.0.1:2222",
	}, up, down)
	if err != nil {
		t.Fatalf("SaveTCPStream: %v", err)
	}
	if stream.ID == "" || stream.TS == 0 || stream.BlobRef == "" {
		t.Fatalf("incomplete TCP stream: %+v", stream)
	}
	if stream.PreviewUp != string(up) || stream.PreviewDown != string(down) {
		t.Fatalf("TCP previews = %q / %q", stream.PreviewUp, stream.PreviewDown)
	}
	var bytesUp, bytesDown int64
	var blobRef string
	if err := database.QueryRow(`SELECT bytes_up, bytes_down, blob_ref FROM raw_tcp_streams WHERE id = ?`, stream.ID).Scan(&bytesUp, &bytesDown, &blobRef); err != nil {
		t.Fatalf("query TCP stream: %v", err)
	}
	if bytesUp != int64(len(up)) || bytesDown != int64(len(down)) || blobRef != stream.BlobRef {
		t.Fatalf("stored TCP row mismatch: up=%d down=%d ref=%q", bytesUp, bytesDown, blobRef)
	}
	path, err := store.BlobPath(stream.BlobRef)
	if err != nil {
		t.Fatalf("BlobPath TCP: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat TCP blob: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("TCP blob mode = %o, want 600", info.Mode().Perm())
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read TCP blob: %v", err)
	}
	if string(content) != string(up)+string(down) {
		t.Fatalf("TCP blob content = %q", content)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatalf("read TCP blob directory: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".rawcap-") {
			t.Fatalf("leftover temporary blob %q", entry.Name())
		}
	}
	payload := []byte("datagram-bytes")
	datagram, err := store.SaveUDPDatagram(RawUDPDatagram{
		TaskID: "task-store",
		Src:    "127.0.0.1:3333",
		Dst:    "127.0.0.1:4444",
	}, payload)
	if err != nil {
		t.Fatalf("SaveUDPDatagram: %v", err)
	}
	if datagram.ID == "" || datagram.Size != len(payload) || datagram.Preview != string(payload) || datagram.BlobRef == "" {
		t.Fatalf("incomplete UDP datagram: %+v", datagram)
	}
	udpPath, err := store.BlobPath(datagram.BlobRef)
	if err != nil {
		t.Fatalf("BlobPath UDP: %v", err)
	}
	udpInfo, err := os.Stat(udpPath)
	if err != nil {
		t.Fatalf("stat UDP blob: %v", err)
	}
	if udpInfo.Mode().Perm() != 0o600 {
		t.Fatalf("UDP blob mode = %o, want 600", udpInfo.Mode().Perm())
	}
	udpContent, err := os.ReadFile(udpPath)
	if err != nil {
		t.Fatalf("read UDP blob: %v", err)
	}
	if string(udpContent) != string(payload) {
		t.Fatalf("UDP blob content = %q", udpContent)
	}
	if _, err := store.BlobPath("../escape"); err == nil {
		t.Fatal("BlobPath accepted an invalid blob reference")
	}
}

func TestSOCKS5IdleStreamCloses(t *testing.T) {
	store, database := openTestStore(t)
	echoAddress := startTCPEchoServer(t)
	server := startTestServer(t, Config{
		RecordingEnabled: true,
		TaskID:           "task-idle",
		SOCKS5Enabled:    true,
		SOCKS5Addr:       "127.0.0.1:0",
		IdleTimeout:      120 * time.Millisecond,
	}, store)
	connection, method := openSOCKS5Control(t, server.SOCKS5Addr().String(), []byte{0x00})
	if method != 0x00 {
		t.Fatalf("selected method = %d, want 0", method)
	}
	host, portText, err := net.SplitHostPort(echoAddress)
	if err != nil {
		t.Fatalf("split echo address: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse echo port: %v", err)
	}
	reply := sendSOCKS5Request(t, connection, 0x01, net.ParseIP(host), port)
	if reply[1] != 0x00 {
		t.Fatalf("CONNECT reply = %d, want 0", reply[1])
	}
	_ = connection.SetReadDeadline(time.Now().Add(2 * time.Second))
	buffer := make([]byte, 16)
	if _, err := connection.Read(buffer); err == nil {
		t.Fatal("idle TCP stream stayed open")
	}
	waitForCount(t, database, `SELECT count(*) FROM raw_tcp_streams WHERE task_id = ?`, "task-idle")
}

func TestTransparentOriginalDestinationAndLoopProtection(t *testing.T) {
	local := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1081}
	if !isSelfRedirect("127.0.0.1:1081", local) {
		t.Fatal("self redirect was not detected")
	}
	if isSelfRedirect("127.0.0.1:80", local) {
		t.Fatal("non-self destination was flagged as self redirect")
	}
	wildcard := &net.TCPAddr{IP: net.IPv4zero, Port: 1081}
	if !isSelfRedirect("127.0.0.1:1081", wildcard) {
		t.Fatal("wildcard listener self redirect was not detected")
	}
	if runtime.GOOS != "linux" {
		if _, err := OriginalDestination(nil); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("OriginalDestination error = %v, want ErrUnsupported", err)
		}
		store, _ := openTestStore(t)
		_, err := Start(context.Background(), Config{
			RecordingEnabled:      true,
			SOCKS5Enabled:         true,
			SOCKS5Addr:            "127.0.0.1:0",
			TransparentTCPEnabled: true,
			TransparentTCPAddr:    "127.0.0.1:0",
		}, store)
		if !errors.Is(err, ErrUnsupported) {
			t.Fatalf("Start transparent on non-Linux error = %v, want ErrUnsupported", err)
		}
		return
	}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	if _, err := OriginalDestination(left); err == nil {
		t.Fatal("OriginalDestination accepted a non-socket connection")
	}
}
