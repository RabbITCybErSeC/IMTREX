package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

type mockSOCKS5Proxy struct {
	listener    net.Listener
	connections atomic.Int32
	denyPort    int
	mutex       sync.Mutex
	targetPorts []int
}

func startMockSOCKS5Proxy(t *testing.T, denyPort int) *mockSOCKS5Proxy {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock proxy: %v", err)
	}
	proxy := &mockSOCKS5Proxy{listener: listener, denyPort: denyPort}
	go proxy.serve()
	t.Cleanup(func() {
		_ = listener.Close()
	})
	return proxy
}

func (proxy *mockSOCKS5Proxy) address() string {
	return "socks5h://" + proxy.listener.Addr().String()
}

func (proxy *mockSOCKS5Proxy) serve() {
	for {
		connection, err := proxy.listener.Accept()
		if err != nil {
			return
		}
		proxy.connections.Add(1)
		go proxy.handle(connection)
	}
}

func (proxy *mockSOCKS5Proxy) handle(connection net.Conn) {
	defer connection.Close()
	reader := bufio.NewReader(connection)
	header := make([]byte, 2)
	if _, err := io.ReadFull(reader, header); err != nil || header[0] != 0x05 {
		return
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(reader, methods); err != nil {
		return
	}
	if _, err := connection.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	requestHeader := make([]byte, 4)
	if _, err := io.ReadFull(reader, requestHeader); err != nil {
		return
	}
	switch requestHeader[3] {
	case 0x01:
		discard := make([]byte, 4)
		if _, err := io.ReadFull(reader, discard); err != nil {
			return
		}
	case 0x04:
		discard := make([]byte, 16)
		if _, err := io.ReadFull(reader, discard); err != nil {
			return
		}
	case 0x03:
		length, err := reader.ReadByte()
		if err != nil {
			return
		}
		host := make([]byte, int(length))
		if _, err := io.ReadFull(reader, host); err != nil {
			return
		}
	default:
		return
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(reader, portBytes); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBytes))
	proxy.mutex.Lock()
	proxy.targetPorts = append(proxy.targetPorts, port)
	proxy.mutex.Unlock()
	if proxy.denyPort > 0 && port == proxy.denyPort {
		_, _ = connection.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	_, _ = connection.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
}

func TestRunRefusesUnsupportedFlags(t *testing.T) {
	refused := []string{"-sS", "-sU", "-sn", "-PE", "-sV", "-sC"}
	for _, flag := range refused {
		t.Run(flag, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run([]string{flag, "-p", "80", "127.0.0.1"}, &stdout, &stderr, func(string) string { return "socks5h://127.0.0.1:1080" })
			if code == 0 {
				t.Fatalf("expected non-zero exit for %s", flag)
			}
			if !strings.Contains(stderr.String(), flag) {
				t.Fatalf("stderr %q does not name refused flag %s", stderr.String(), flag)
			}
			if stdout.Len() != 0 {
				t.Fatalf("refused flag wrote stdout: %q", stdout.String())
			}
		})
	}
}

func TestRunScansThroughSOCKS5ProxyAndWritesXML(t *testing.T) {
	proxy := startMockSOCKS5Proxy(t, 81)
	outputPath := filepath.Join(t.TempDir(), "scan.xml")
	var stdout, stderr bytes.Buffer
	code := run([]string{"-sT", "-Pn", "-p", "80,81", "-oX", outputPath, "127.0.0.1"}, &stdout, &stderr, func(name string) string {
		if name == "ALL_PROXY" {
			return proxy.address()
		}
		return ""
	})
	if code != 0 {
		t.Fatalf("run exit=%d stderr=%q", code, stderr.String())
	}
	if proxy.connections.Load() != 2 {
		t.Fatalf("proxy connections = %d, want 2", proxy.connections.Load())
	}
	content, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read XML: %v", err)
	}
	var document nmapRunXML
	if err := xml.Unmarshal(content, &document); err != nil {
		t.Fatalf("parse XML: %v", err)
	}
	if len(document.Hosts) != 1 || document.Hosts[0].Address == nil || document.Hosts[0].Address.Address != "127.0.0.1" {
		t.Fatalf("unexpected host XML: %+v", document.Hosts)
	}
	if len(document.Hosts[0].Ports.Ports) != 2 {
		t.Fatalf("ports = %+v", document.Hosts[0].Ports.Ports)
	}
	if document.Hosts[0].Ports.Ports[0].State.State != stateOpen {
		t.Fatalf("port 80 state = %q, want open", document.Hosts[0].Ports.Ports[0].State.State)
	}
	if document.Hosts[0].Ports.Ports[1].State.State != stateInconclusive {
		t.Fatalf("denied port 81 state = %q, want inconclusive", document.Hosts[0].Ports.Ports[1].State.State)
	}
	if !strings.Contains(stdout.String(), "open") || !strings.Contains(stdout.String(), "inconclusive") {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestRunReportsInconclusiveWhenProxyMissing(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen direct target: %v", err)
	}
	defer listener.Close()
	accepted := atomic.Int32{}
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
	port := listener.Addr().(*net.TCPAddr).Port
	outputPath := filepath.Join(t.TempDir(), "missing-proxy.xml")
	var stdout, stderr bytes.Buffer
	code := run([]string{"-p", strconv.Itoa(port), "-oX", outputPath, "127.0.0.1"}, &stdout, &stderr, func(string) string { return "" })
	if code != 0 {
		t.Fatalf("run exit=%d stderr=%q", code, stderr.String())
	}
	if accepted.Load() != 0 {
		t.Fatalf("direct target accepted %d connections without ALL_PROXY", accepted.Load())
	}
	content, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read XML: %v", err)
	}
	if !strings.Contains(string(content), `state="inconclusive"`) {
		t.Fatalf("XML missing inconclusive state: %s", content)
	}
	if strings.Contains(string(content), `state="closed"`) || strings.Contains(string(content), `state="filtered"`) {
		t.Fatalf("XML falsely reported closed/filtered: %s", content)
	}
}

func TestRunEnforcesConnectionCap(t *testing.T) {
	originalCap := scanMaxConnections
	scanMaxConnections = 3
	t.Cleanup(func() { scanMaxConnections = originalCap })
	proxy := startMockSOCKS5Proxy(t, 0)
	outputPath := filepath.Join(t.TempDir(), "capped.xml")
	var stdout, stderr bytes.Buffer
	code := run([]string{"-p", "1-6", "-oX", outputPath, "127.0.0.1"}, &stdout, &stderr, func(string) string { return proxy.address() })
	if code != 0 {
		t.Fatalf("run exit=%d stderr=%q", code, stderr.String())
	}
	if proxy.connections.Load() != 3 {
		t.Fatalf("proxy connections = %d, want 3", proxy.connections.Load())
	}
	content, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read XML: %v", err)
	}
	if !strings.Contains(string(content), "connection cap reached") {
		t.Fatalf("XML missing cap notice: %s", content)
	}
}

func TestRunOpenOnlyAndNormalOutput(t *testing.T) {
	proxy := startMockSOCKS5Proxy(t, 81)
	outputPath := filepath.Join(t.TempDir(), "scan.txt")
	var stdout, stderr bytes.Buffer
	code := run([]string{"--open", "-p", "80,81", "-oN", outputPath, "127.0.0.1"}, &stdout, &stderr, func(string) string { return proxy.address() })
	if code != 0 {
		t.Fatalf("run exit=%d stderr=%q", code, stderr.String())
	}
	content, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read normal output: %v", err)
	}
	if !strings.Contains(string(content), "80/tcp") || strings.Contains(string(content), "81/tcp") {
		t.Fatalf("--open output = %q", string(content))
	}
}
