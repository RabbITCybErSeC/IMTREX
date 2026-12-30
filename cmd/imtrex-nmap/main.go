package main

import (
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	maxConnections     = 1024
	maxRuntime         = 5 * time.Minute
	connectTimeout     = 5 * time.Second
	defaultPortRange   = "1-1024"
	proxyEnvironment   = "ALL_PROXY"
	stateOpen          = "open"
	stateInconclusive  = "inconclusive"
	outputVersion      = "1.04"
	scannerVersion     = "1.0"
	proxyDialErrorText = "proxy connect failed"
)

var (
	scanMaxConnections = maxConnections
	scanMaxRuntime     = maxRuntime
	scanConnectTimeout = connectTimeout
)

type PortResult struct {
	Port   int
	State  string
	Reason string
}

type ScanResult struct {
	Target   string
	Address  string
	Hostname string
	Ports    []PortResult
}

type scanOptions struct {
	Ports        []int
	PortSpec     string
	OutputXML    string
	OutputNormal string
	OpenOnly     bool
	AssumeUp     bool
	ConnectScan  bool
	Targets      []string
	OriginalArgs string
}

type socksProxy struct {
	Address  string
	Username string
	Password string
}

type proxyReplyError struct {
	Code byte
}

func (replyErr *proxyReplyError) Error() string {
	switch replyErr.Code {
	case 0x01:
		return "SOCKS5 general failure"
	case 0x02:
		return "SOCKS5 connection not allowed by ruleset"
	case 0x03:
		return "SOCKS5 network unreachable"
	case 0x04:
		return "SOCKS5 host unreachable"
	case 0x05:
		return "SOCKS5 connection refused"
	case 0x06:
		return "SOCKS5 TTL expired"
	case 0x07:
		return "SOCKS5 command not supported"
	case 0x08:
		return "SOCKS5 address type not supported"
	default:
		return fmt.Sprintf("SOCKS5 reply code 0x%02x", replyErr.Code)
	}
}

type nmapRunXML struct {
	XMLName          xml.Name      `xml:"nmaprun"`
	Scanner          string        `xml:"scanner,attr"`
	Args             string        `xml:"args,attr"`
	Start            int64         `xml:"start,attr"`
	StartStr         string        `xml:"startstr,attr"`
	Version          string        `xml:"version,attr"`
	XMLOutputVersion string        `xml:"xmloutputversion,attr"`
	ScanInfo         nmapScanInfo  `xml:"scaninfo"`
	Hosts            []nmapHostXML `xml:"host"`
	RunStats         nmapRunStats  `xml:"runstats"`
}

type nmapScanInfo struct {
	Type     string `xml:"type,attr"`
	Protocol string `xml:"protocol,attr"`
	Services string `xml:"services,attr"`
}

type nmapHostXML struct {
	Status    nmapHostStatus `xml:"status"`
	Address   *nmapAddress   `xml:"address,omitempty"`
	Hostnames nmapHostnames  `xml:"hostnames"`
	Ports     nmapPortsXML   `xml:"ports"`
}

type nmapHostStatus struct {
	State  string `xml:"state,attr"`
	Reason string `xml:"reason,attr,omitempty"`
}

type nmapAddress struct {
	Address string `xml:"addr,attr"`
	Type    string `xml:"addrtype,attr"`
}

type nmapHostnames struct {
	Names []nmapHostname `xml:"hostname"`
}

type nmapHostname struct {
	Name string `xml:"name,attr"`
}

type nmapPortsXML struct {
	Ports []nmapPortXML `xml:"port"`
}

type nmapPortXML struct {
	Protocol string        `xml:"protocol,attr"`
	PortID   int           `xml:"portid,attr"`
	State    nmapPortState `xml:"state"`
}

type nmapPortState struct {
	State  string `xml:"state,attr"`
	Reason string `xml:"reason,attr,omitempty"`
}

type nmapRunStats struct {
	Finished nmapFinished `xml:"finished"`
	Hosts    nmapHostsSum `xml:"hosts"`
}

type nmapFinished struct {
	Time    int64  `xml:"time,attr"`
	TimeStr string `xml:"timestr,attr"`
	Elapsed string `xml:"elapsed,attr"`
	Summary string `xml:"summary,attr"`
	Exit    string `xml:"exit,attr"`
}

type nmapHostsSum struct {
	Up    int `xml:"up,attr"`
	Down  int `xml:"down,attr"`
	Total int `xml:"total,attr"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, os.Getenv))
}

func run(arguments []string, stdout, stderr io.Writer, getenv func(string) string) int {
	options, err := parseArguments(arguments)
	if err != nil {
		fmt.Fprintf(stderr, "imtrex-nmap: %v\n", err)
		return 2
	}
	proxy, proxyErr := parseProxy(getenv(proxyEnvironment))
	if proxyErr != nil {
		fmt.Fprintf(stderr, "imtrex-nmap: %v; no direct connections will be attempted\n", proxyErr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), scanMaxRuntime)
	defer cancel()
	startedAt := time.Now()
	results, attempts := scanTargets(ctx, options, proxy, proxyErr)
	elapsed := time.Since(startedAt)
	if options.OutputXML != "" {
		if err := writeXMLOutput(options.OutputXML, options, results, startedAt, elapsed, stdout); err != nil {
			fmt.Fprintf(stderr, "imtrex-nmap: %v\n", err)
			return 1
		}
	}
	if options.OutputNormal != "" {
		if err := writeNormalOutput(options.OutputNormal, options, results, elapsed, attempts, stdout); err != nil {
			fmt.Fprintf(stderr, "imtrex-nmap: %v\n", err)
			return 1
		}
	} else {
		writeText(stdout, options, results, elapsed, attempts)
	}
	return 0
}

func parseArguments(arguments []string) (scanOptions, error) {
	options := scanOptions{
		OriginalArgs: strings.Join(arguments, " "),
	}
	portSpec := defaultPortRange
	positionalOnly := false
	for index := 0; index < len(arguments); index++ {
		argument := arguments[index]
		if positionalOnly {
			options.Targets = append(options.Targets, argument)
			continue
		}
		if argument == "--" {
			positionalOnly = true
			continue
		}
		if argument == "--open" {
			options.OpenOnly = true
			continue
		}
		if argument == "-Pn" {
			options.AssumeUp = true
			continue
		}
		if argument == "-sT" {
			options.ConnectScan = true
			continue
		}
		if refusal := refusedFlagReason(argument); refusal != "" {
			return scanOptions{}, fmt.Errorf("refusing %s: %s", argument, refusal)
		}
		if argument == "-p" {
			if index+1 >= len(arguments) {
				return scanOptions{}, errors.New("-p requires a port specification")
			}
			index++
			portSpec = arguments[index]
			continue
		}
		if strings.HasPrefix(argument, "-p") && len(argument) > 2 {
			portSpec = argument[2:]
			continue
		}
		if argument == "-oX" || argument == "-oN" {
			if index+1 >= len(arguments) {
				return scanOptions{}, fmt.Errorf("%s requires an output path", argument)
			}
			index++
			if argument == "-oX" {
				options.OutputXML = arguments[index]
			} else {
				options.OutputNormal = arguments[index]
			}
			continue
		}
		if strings.HasPrefix(argument, "-oX") && len(argument) > 3 {
			options.OutputXML = argument[3:]
			continue
		}
		if strings.HasPrefix(argument, "-oN") && len(argument) > 3 {
			options.OutputNormal = argument[3:]
			continue
		}
		if strings.HasPrefix(argument, "-") && argument != "-" {
			return scanOptions{}, fmt.Errorf("unsupported nmap option %q: imtrex-nmap supports only -p, -Pn, -sT, -oX, -oN, --open, and targets", argument)
		}
		options.Targets = append(options.Targets, argument)
	}
	ports, err := parsePortSpec(portSpec)
	if err != nil {
		return scanOptions{}, err
	}
	options.Ports = ports
	options.PortSpec = portSpec
	targets, err := expandTargets(options.Targets)
	if err != nil {
		return scanOptions{}, err
	}
	if len(targets) == 0 {
		return scanOptions{}, errors.New("no targets specified")
	}
	options.Targets = targets
	return options, nil
}

func refusedFlagReason(argument string) string {
	if strings.HasPrefix(argument, "-sS") {
		return "raw SYN scans require privileges and are not available in the sandbox; use the -sT TCP connect scan"
	}
	if strings.HasPrefix(argument, "-sU") || strings.HasPrefix(argument, "-sU:") {
		return "UDP scans are not available in the sandbox; only TCP connect scans (-sT) are supported"
	}
	if strings.HasPrefix(argument, "-sV") {
		return "service/version detection is not available in the sandbox; only TCP connect scans (-sT) are supported"
	}
	if strings.HasPrefix(argument, "-sC") {
		return "default NSE scripts are not available in the sandbox; only TCP connect scans (-sT) are supported"
	}
	if argument == "-A" {
		return "aggressive scanning (which includes service detection and scripts) is not available in the sandbox"
	}
	switch argument {
	case "-sn", "-sP", "-PE", "-PP", "-PM", "-PI", "-PS", "-PA", "-PR", "-PO", "-PY":
		return "ICMP and host-discovery probes are not available in the sandbox; only TCP connect scans through the SOCKS5 proxy are supported"
	}
	if strings.HasPrefix(argument, "-s") && argument != "-sT" {
		return "only the -sT TCP connect scan is supported in the sandbox"
	}
	if strings.HasPrefix(argument, "-O") || argument == "-O2" {
		return "OS detection is not available in the sandbox"
	}
	return ""
}

func parsePortSpec(spec string) ([]int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, errors.New("port specification is empty")
	}
	if strings.EqualFold(spec, "U:") || strings.HasPrefix(spec, "U:") || strings.HasPrefix(spec, "u:") {
		return nil, errors.New("UDP port specifications are not supported; only TCP connect scans are supported")
	}
	if strings.HasPrefix(spec, "T:") || strings.HasPrefix(spec, "t:") {
		spec = spec[2:]
	}
	if spec == "-" {
		ports := make([]int, 0, 65535)
		for port := 1; port <= 65535; port++ {
			ports = append(ports, port)
		}
		return ports, nil
	}
	seen := map[int]bool{}
	for _, piece := range strings.Split(spec, ",") {
		piece = strings.TrimSpace(piece)
		if piece == "" {
			return nil, fmt.Errorf("invalid port specification %q", spec)
		}
		if strings.Contains(piece, "-") {
			bounds := strings.SplitN(piece, "-", 2)
			start, startErr := strconv.Atoi(strings.TrimSpace(bounds[0]))
			end, endErr := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if startErr != nil || endErr != nil || start < 1 || end > 65535 || start > end {
				return nil, fmt.Errorf("invalid port range %q", piece)
			}
			for port := start; port <= end; port++ {
				seen[port] = true
			}
			continue
		}
		port, err := strconv.Atoi(piece)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid port %q", piece)
		}
		seen[port] = true
	}
	ports := make([]int, 0, len(seen))
	for port := range seen {
		ports = append(ports, port)
	}
	sort.Ints(ports)
	if len(ports) == 0 {
		return nil, errors.New("no ports specified")
	}
	return ports, nil
}

func expandTargets(inputs []string) ([]string, error) {
	var targets []string
	for _, input := range inputs {
		for _, rawTarget := range strings.Split(input, ",") {
			target := strings.TrimSpace(rawTarget)
			if target == "" {
				continue
			}
			if strings.ContainsAny(target, "\x00\r\n\t ") {
				return nil, fmt.Errorf("invalid target %q", target)
			}
			if prefix, err := netip.ParsePrefix(target); err == nil {
				address := prefix.Masked().Addr()
				count := 0
				for {
					count++
					if count > scanMaxConnections {
						return nil, fmt.Errorf("target range %q exceeds the %d-connection cap", target, scanMaxConnections)
					}
					targets = append(targets, address.String())
					if !prefix.Contains(address) || address == lastAddressInPrefix(prefix) {
						break
					}
					address = address.Next()
					if !prefix.Contains(address) {
						break
					}
				}
				continue
			}
			if addr, err := netip.ParseAddr(strings.Trim(target, "[]")); err == nil {
				targets = append(targets, addr.Unmap().String())
				continue
			}
			if strings.ContainsAny(target, "/:\\") {
				return nil, fmt.Errorf("invalid target %q: hostnames, IP addresses, and CIDR ranges are supported", target)
			}
			if len(target) > 253 {
				return nil, fmt.Errorf("target hostname is too long")
			}
			targets = append(targets, strings.ToLower(target))
		}
	}
	return targets, nil
}

func lastAddressInPrefix(prefix netip.Prefix) netip.Addr {
	address := prefix.Masked().Addr()
	bits := address.BitLen()
	if bits == 32 {
		value := binary.BigEndian.Uint32(address.AsSlice())
		mask := ^uint32(0) >> prefix.Bits()
		value |= mask
		var raw [4]byte
		binary.BigEndian.PutUint32(raw[:], value)
		return netip.AddrFrom4(raw)
	}
	raw := address.As16()
	for bit := prefix.Bits(); bit < 128; bit++ {
		raw[bit/8] |= 1 << (7 - uint(bit%8))
	}
	return netip.AddrFrom16(raw)
}

func parseProxy(raw string) (socksProxy, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return socksProxy{}, errors.New("ALL_PROXY is not set; refusing to connect directly")
	}
	if !strings.Contains(raw, "://") {
		raw = "socks5h://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return socksProxy{}, fmt.Errorf("invalid ALL_PROXY: %v", err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "socks5h" && scheme != "socks5" {
		return socksProxy{}, fmt.Errorf("ALL_PROXY scheme %q is not supported; only SOCKS5h is allowed", parsed.Scheme)
	}
	host := strings.TrimSpace(parsed.Hostname())
	if host == "" {
		return socksProxy{}, errors.New("ALL_PROXY has no host")
	}
	portText := parsed.Port()
	if portText == "" {
		portText = "1080"
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return socksProxy{}, fmt.Errorf("ALL_PROXY has an invalid port %q", portText)
	}
	proxy := socksProxy{Address: net.JoinHostPort(host, portText)}
	if parsed.User != nil {
		proxy.Username = parsed.User.Username()
		proxy.Password, _ = parsed.User.Password()
	}
	return proxy, nil
}

func scanTargets(ctx context.Context, options scanOptions, proxy socksProxy, proxyErr error) ([]ScanResult, int) {
	results := make([]ScanResult, 0, len(options.Targets))
	attempts := 0
	for _, target := range options.Targets {
		result := ScanResult{Target: target}
		if addr, err := netip.ParseAddr(target); err == nil {
			result.Address = addr.String()
		} else {
			result.Hostname = target
		}
		result.Ports = make([]PortResult, 0, len(options.Ports))
		for _, port := range options.Ports {
			portResult := PortResult{Port: port}
			switch {
			case proxyErr != nil:
				portResult.State = stateInconclusive
				portResult.Reason = proxyErr.Error()
			case ctx.Err() != nil:
				portResult.State = stateInconclusive
				portResult.Reason = "runtime cap reached: " + ctx.Err().Error()
			case attempts >= scanMaxConnections:
				portResult.State = stateInconclusive
				portResult.Reason = fmt.Sprintf("connection cap reached (%d connections)", scanMaxConnections)
			default:
				attempts++
				if err := dialThroughProxy(ctx, proxy, target, port); err != nil {
					portResult.State = stateInconclusive
					portResult.Reason = err.Error()
				} else {
					portResult.State = stateOpen
					portResult.Reason = "TCP connect succeeded through the SOCKS5 proxy"
				}
			}
			result.Ports = append(result.Ports, portResult)
		}
		results = append(results, result)
	}
	return results, attempts
}

func dialThroughProxy(ctx context.Context, proxy socksProxy, host string, port int) error {
	dialer := &net.Dialer{Timeout: scanConnectTimeout}
	connection, err := dialer.DialContext(ctx, "tcp", proxy.Address)
	if err != nil {
		return fmt.Errorf("%s: %v", proxyDialErrorText, err)
	}
	defer connection.Close()
	stopCancellation := context.AfterFunc(ctx, func() {
		_ = connection.Close()
	})
	defer stopCancellation()
	deadline := time.Now().Add(scanConnectTimeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	_ = connection.SetDeadline(deadline)

	methods := []byte{0x00}
	if proxy.Username != "" || proxy.Password != "" {
		methods = []byte{0x00, 0x02}
	}
	greeting := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := connection.Write(greeting); err != nil {
		return fmt.Errorf("%s greeting: %v", proxyDialErrorText, err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(connection, reply); err != nil {
		return fmt.Errorf("%s greeting reply: %v", proxyDialErrorText, err)
	}
	if reply[0] != 0x05 {
		return fmt.Errorf("%s: unexpected SOCKS version %d", proxyDialErrorText, reply[0])
	}
	switch reply[1] {
	case 0x00:
	case 0x02:
		if proxy.Username == "" && proxy.Password == "" {
			return fmt.Errorf("%s: proxy requested username/password authentication", proxyDialErrorText)
		}
		if err := authenticateProxy(connection, proxy); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%s: proxy rejected authentication methods (0x%02x)", proxyDialErrorText, reply[1])
	}

	addressBytes, err := encodeSOCKS5Address(host)
	if err != nil {
		return err
	}
	connectRequest := append([]byte{0x05, 0x01, 0x00}, addressBytes...)
	connectRequest = append(connectRequest, byte(port>>8), byte(port))
	if _, err := connection.Write(connectRequest); err != nil {
		return fmt.Errorf("%s connect request: %v", proxyDialErrorText, err)
	}
	header := make([]byte, 4)
	if _, err := io.ReadFull(connection, header); err != nil {
		return fmt.Errorf("%s connect reply: %v", proxyDialErrorText, err)
	}
	if header[0] != 0x05 {
		return fmt.Errorf("%s: unexpected SOCKS version in reply %d", proxyDialErrorText, header[0])
	}
	if header[1] != 0x00 {
		return &proxyReplyError{Code: header[1]}
	}
	if err := discardSOCKS5BoundAddress(connection, header[3]); err != nil {
		return fmt.Errorf("%s connect reply: %v", proxyDialErrorText, err)
	}
	return nil
}

func authenticateProxy(connection net.Conn, proxy socksProxy) error {
	if len(proxy.Username) > 255 || len(proxy.Password) > 255 {
		return errors.New("ALL_PROXY credentials are too long")
	}
	request := []byte{0x01, byte(len(proxy.Username))}
	request = append(request, proxy.Username...)
	request = append(request, byte(len(proxy.Password)))
	request = append(request, proxy.Password...)
	if _, err := connection.Write(request); err != nil {
		return fmt.Errorf("%s authentication: %v", proxyDialErrorText, err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(connection, reply); err != nil {
		return fmt.Errorf("%s authentication reply: %v", proxyDialErrorText, err)
	}
	if reply[1] != 0x00 {
		return errors.New("SOCKS5 username/password authentication failed")
	}
	return nil
}

func encodeSOCKS5Address(host string) ([]byte, error) {
	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		addr = addr.Unmap()
		if addr.Is4() {
			raw := addr.As4()
			return append([]byte{0x01}, raw[:]...), nil
		}
		raw := addr.As16()
		return append([]byte{0x04}, raw[:]...), nil
	}
	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("target hostname %q cannot be encoded in a SOCKS5 request", host)
	}
	return append([]byte{0x03, byte(len(host))}, host...), nil
}

func discardSOCKS5BoundAddress(connection net.Conn, addressType byte) error {
	var addressLength int
	switch addressType {
	case 0x01:
		addressLength = 4
	case 0x04:
		addressLength = 16
	case 0x03:
		lengthByte := make([]byte, 1)
		if _, err := io.ReadFull(connection, lengthByte); err != nil {
			return err
		}
		addressLength = int(lengthByte[0])
	default:
		return fmt.Errorf("unsupported SOCKS5 address type 0x%02x", addressType)
	}
	discard := make([]byte, addressLength+2)
	_, err := io.ReadFull(connection, discard)
	return err
}

func writeXMLOutput(path string, options scanOptions, results []ScanResult, startedAt time.Time, elapsed time.Duration, stdout io.Writer) error {
	document := buildXMLDocument(options, results, startedAt, elapsed)
	encoded, err := xml.MarshalIndent(document, "", "  ")
	if err != nil {
		return fmt.Errorf("encode nmap XML: %v", err)
	}
	content := append([]byte(xml.Header), encoded...)
	content = append(content, '\n')
	if path == "-" {
		_, err = stdout.Write(content)
		return err
	}
	if err := os.WriteFile(path, content, 0o644); err != nil {
		return fmt.Errorf("write XML output %s: %v", path, err)
	}
	return nil
}

func buildXMLDocument(options scanOptions, results []ScanResult, startedAt time.Time, elapsed time.Duration) nmapRunXML {
	portsText := options.PortSpec
	document := nmapRunXML{
		Scanner:          "imtrex-nmap",
		Args:             options.OriginalArgs,
		Start:            startedAt.Unix(),
		StartStr:         startedAt.Format(time.RFC3339),
		Version:          "imtrex-nmap " + scannerVersion,
		XMLOutputVersion: outputVersion,
		ScanInfo: nmapScanInfo{
			Type:     "connect",
			Protocol: "tcp",
			Services: portsText,
		},
	}
	for _, result := range results {
		host := nmapHostXML{
			Status: nmapHostStatus{State: "up", Reason: "user-set"},
		}
		if result.Address != "" {
			addressType := "ipv4"
			if addr, err := netip.ParseAddr(result.Address); err == nil && addr.Is6() {
				addressType = "ipv6"
			}
			host.Address = &nmapAddress{Address: result.Address, Type: addressType}
		}
		if result.Hostname != "" {
			host.Hostnames.Names = append(host.Hostnames.Names, nmapHostname{Name: result.Hostname})
		}
		for _, port := range result.Ports {
			if port.State != stateOpen && options.OpenOnly {
				continue
			}
			host.Ports.Ports = append(host.Ports.Ports, nmapPortXML{
				Protocol: "tcp",
				PortID:   port.Port,
				State:    nmapPortState{State: port.State, Reason: port.Reason},
			})
		}
		document.Hosts = append(document.Hosts, host)
	}
	finishedAt := time.Now()
	document.RunStats = nmapRunStats{
		Finished: nmapFinished{
			Time:    finishedAt.Unix(),
			TimeStr: finishedAt.Format(time.RFC3339),
			Elapsed: strconv.FormatFloat(elapsed.Seconds(), 'f', 2, 64),
			Summary: fmt.Sprintf("%d IP addresses (%d hosts up) scanned in %.2f seconds", len(results), len(results), elapsed.Seconds()),
			Exit:    "success",
		},
		Hosts: nmapHostsSum{Up: len(results), Down: 0, Total: len(results)},
	}
	return document
}

func writeNormalOutput(path string, options scanOptions, results []ScanResult, elapsed time.Duration, attempts int, stdout io.Writer) error {
	if path == "-" {
		writeText(stdout, options, results, elapsed, attempts)
		return nil
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("write normal output %s: %v", path, err)
	}
	writeText(file, options, results, elapsed, attempts)
	if err := file.Close(); err != nil {
		return fmt.Errorf("close normal output %s: %v", path, err)
	}
	return nil
}

func writeText(writer io.Writer, options scanOptions, results []ScanResult, elapsed time.Duration, attempts int) {
	fmt.Fprintln(writer, "Starting imtrex-nmap (TCP connect via SOCKS5h)")
	for _, result := range results {
		fmt.Fprintf(writer, "Nmap scan report for %s\n", result.Target)
		fmt.Fprintln(writer, "Host is up.")
		fmt.Fprintln(writer, "PORT     STATE          REASON")
		shown := 0
		for _, port := range result.Ports {
			if port.State != stateOpen && options.OpenOnly {
				continue
			}
			shown++
			fmt.Fprintf(writer, "%-8s %-14s %s\n", fmt.Sprintf("%d/tcp", port.Port), port.State, port.Reason)
		}
		if shown == 0 {
			fmt.Fprintln(writer, "(no open ports)")
		}
	}
	fmt.Fprintf(writer, "Nmap done: %d hosts scanned in %.2f seconds (%d TCP connection attempts)\n", len(results), elapsed.Seconds(), attempts)
}
