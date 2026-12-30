package sandbox

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeDockerContainer struct {
	ID           string
	Name         string
	Request      DockerContainerCreateRequest
	Running      bool
	Networks     map[string]DockerEndpointResource
	ExecRequests []DockerExecCreateRequest
}

type fakeDockerExec struct {
	ID          string
	ContainerID string
	Request     DockerExecCreateRequest
	ExitCode    int
	Stdout      string
	Stderr      string
	Delay       time.Duration
}

type fakeDockerEngine struct {
	mutex          sync.Mutex
	networks       map[string]*DockerNetworkResource
	networkNames   map[string]string
	containers     map[string]*fakeDockerContainer
	containerNames map[string]string
	execs          map[string]*fakeDockerExec
	execRequests   []DockerExecCreateRequest
	nextID         int
	removeCalls    int
	failRemove     map[string]bool
	noopRemove     map[string]bool
}

func newFakeDockerEngine() *fakeDockerEngine {
	return &fakeDockerEngine{
		networks:       map[string]*DockerNetworkResource{},
		networkNames:   map[string]string{},
		containers:     map[string]*fakeDockerContainer{},
		containerNames: map[string]string{},
		execs:          map[string]*fakeDockerExec{},
		failRemove:     map[string]bool{},
		noopRemove:     map[string]bool{},
	}
}

func (engine *fakeDockerEngine) addNetwork(name, driver string, internal bool, subnet, gateway string) {
	engine.mutex.Lock()
	defer engine.mutex.Unlock()
	engine.nextID++
	id := fmt.Sprintf("network-%d", engine.nextID)
	engine.networks[id] = &DockerNetworkResource{
		ID:       id,
		Name:     name,
		Driver:   driver,
		Internal: internal,
		IPAM:     DockerIPAM{Driver: "default", Config: []DockerIPAMConfig{{Subnet: subnet, Gateway: gateway}}},
	}
	engine.networkNames[name] = id
}

func (engine *fakeDockerEngine) startTestServer(t *testing.T) string {
	t.Helper()
	// Unix socket paths are limited to ~104 bytes on macOS, shorter than t.TempDir().
	socketDirectory, err := os.MkdirTemp("/tmp", "imtrex-docker-")
	if err != nil {
		t.Fatalf("create socket directory: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDirectory) })
	socketPath := filepath.Join(socketDirectory, "docker.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}
	httpServer := &http.Server{Handler: engine}
	go func() {
		_ = httpServer.Serve(listener)
	}()
	t.Cleanup(func() {
		_ = httpServer.Close()
		_ = listener.Close()
	})
	return socketPath
}

func (engine *fakeDockerEngine) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	pathParts := strings.Split(strings.Trim(request.URL.Path, "/"), "/")
	if request.URL.Path == "/_ping" && request.Method == http.MethodGet {
		writer.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(writer, "OK")
		return
	}
	if len(pathParts) >= 1 && pathParts[0] == "networks" {
		engine.serveNetworks(writer, request, pathParts)
		return
	}
	if len(pathParts) >= 1 && pathParts[0] == "containers" {
		engine.serveContainers(writer, request, pathParts)
		return
	}
	if len(pathParts) >= 1 && pathParts[0] == "exec" {
		engine.serveExec(writer, request, pathParts)
		return
	}
	writeFakeJSON(writer, http.StatusNotFound, map[string]string{"message": "not found"})
}

func (engine *fakeDockerEngine) serveNetworks(writer http.ResponseWriter, request *http.Request, pathParts []string) {
	engine.mutex.Lock()
	defer engine.mutex.Unlock()
	if len(pathParts) == 1 && request.Method == http.MethodGet {
		networks := make([]DockerNetworkResource, 0, len(engine.networks))
		for _, network := range engine.networks {
			networks = append(networks, *network)
		}
		writeFakeJSON(writer, http.StatusOK, networks)
		return
	}
	if len(pathParts) == 2 && pathParts[1] == "create" && request.Method == http.MethodPost {
		var createRequest DockerNetworkCreateRequest
		if err := json.NewDecoder(request.Body).Decode(&createRequest); err != nil {
			writeFakeJSON(writer, http.StatusBadRequest, map[string]string{"message": err.Error()})
			return
		}
		if _, exists := engine.networkNames[createRequest.Name]; exists {
			writeFakeJSON(writer, http.StatusConflict, map[string]string{"message": "network already exists"})
			return
		}
		engine.nextID++
		id := fmt.Sprintf("network-%d", engine.nextID)
		subnetIndex := len(engine.networks) + 1
		network := &DockerNetworkResource{
			ID:       id,
			Name:     createRequest.Name,
			Driver:   createRequest.Driver,
			Internal: createRequest.Internal,
			Labels:   createRequest.Labels,
			IPAM: DockerIPAM{
				Driver: "default",
				Config: []DockerIPAMConfig{{
					Subnet:  fmt.Sprintf("172.30.%d.0/24", subnetIndex),
					Gateway: fmt.Sprintf("172.30.%d.1", subnetIndex),
				}},
			},
		}
		engine.networks[id] = network
		engine.networkNames[createRequest.Name] = id
		writeFakeJSON(writer, http.StatusCreated, DockerNetworkCreateResponse{ID: id})
		return
	}
	if len(pathParts) == 2 && request.Method == http.MethodGet {
		network := engine.findNetwork(pathParts[1])
		if network == nil {
			writeFakeJSON(writer, http.StatusNotFound, map[string]string{"message": "network not found"})
			return
		}
		writeFakeJSON(writer, http.StatusOK, network)
		return
	}
	if len(pathParts) == 2 && request.Method == http.MethodDelete {
		network := engine.findNetwork(pathParts[1])
		if network == nil {
			writeFakeJSON(writer, http.StatusNotFound, map[string]string{"message": "network not found"})
			return
		}
		for _, container := range engine.containers {
			if _, attached := container.Networks[network.Name]; attached {
				writeFakeJSON(writer, http.StatusForbidden, map[string]string{"message": "network has active endpoints"})
				return
			}
		}
		delete(engine.networks, network.ID)
		delete(engine.networkNames, network.Name)
		writer.WriteHeader(http.StatusNoContent)
		return
	}
	if len(pathParts) == 3 && pathParts[2] == "connect" && request.Method == http.MethodPost {
		network := engine.findNetwork(pathParts[1])
		if network == nil {
			writeFakeJSON(writer, http.StatusNotFound, map[string]string{"message": "network not found"})
			return
		}
		var connectRequest DockerNetworkConnectRequest
		if err := json.NewDecoder(request.Body).Decode(&connectRequest); err != nil {
			writeFakeJSON(writer, http.StatusBadRequest, map[string]string{"message": err.Error()})
			return
		}
		container := engine.findContainer(connectRequest.Container)
		if container == nil {
			writeFakeJSON(writer, http.StatusNotFound, map[string]string{"message": "container not found"})
			return
		}
		container.Networks[network.Name] = DockerEndpointResource{
			NetworkID: network.ID,
			IPAddress: fakeNetworkAddress(network, len(container.Networks)+10),
		}
		writer.WriteHeader(http.StatusOK)
		return
	}
	writeFakeJSON(writer, http.StatusNotFound, map[string]string{"message": "unknown network endpoint"})
}

func (engine *fakeDockerEngine) serveContainers(writer http.ResponseWriter, request *http.Request, pathParts []string) {
	engine.mutex.Lock()
	defer engine.mutex.Unlock()
	if len(pathParts) == 2 && pathParts[1] == "json" && request.Method == http.MethodGet {
		filterValue := labelFilterValue(request.URL.Query().Get("filters"), containerRoleLabel)
		summaries := make([]DockerContainerSummary, 0, len(engine.containers))
		for _, container := range engine.containers {
			if filterValue != "" && container.Request.Labels[containerRoleLabel] != filterValue {
				continue
			}
			summaries = append(summaries, DockerContainerSummary{
				ID:     container.ID,
				Names:  []string{"/" + container.Name},
				Labels: container.Request.Labels,
			})
		}
		writeFakeJSON(writer, http.StatusOK, summaries)
		return
	}
	if len(pathParts) == 2 && pathParts[1] == "create" && request.Method == http.MethodPost {
		name := request.URL.Query().Get("name")
		if _, exists := engine.containerNames[name]; exists {
			writeFakeJSON(writer, http.StatusConflict, map[string]string{"message": "container name already exists"})
			return
		}
		var createRequest DockerContainerCreateRequest
		if err := json.NewDecoder(request.Body).Decode(&createRequest); err != nil {
			writeFakeJSON(writer, http.StatusBadRequest, map[string]string{"message": err.Error()})
			return
		}
		engine.nextID++
		id := fmt.Sprintf("container-%d", engine.nextID)
		container := &fakeDockerContainer{
			ID:       id,
			Name:     name,
			Request:  createRequest,
			Networks: map[string]DockerEndpointResource{},
		}
		if network := engine.findNetwork(createRequest.HostConfig.NetworkMode); network != nil {
			container.Networks[network.Name] = DockerEndpointResource{
				NetworkID: network.ID,
				IPAddress: fakeNetworkAddress(network, 2),
			}
		}
		engine.containers[id] = container
		engine.containerNames[name] = id
		writeFakeJSON(writer, http.StatusCreated, DockerContainerCreateResponse{ID: id})
		return
	}
	if len(pathParts) == 3 && pathParts[2] == "start" && request.Method == http.MethodPost {
		container := engine.findContainer(pathParts[1])
		if container == nil {
			writeFakeJSON(writer, http.StatusNotFound, map[string]string{"message": "container not found"})
			return
		}
		container.Running = true
		writer.WriteHeader(http.StatusNoContent)
		return
	}
	if len(pathParts) == 3 && pathParts[2] == "json" && request.Method == http.MethodGet {
		container := engine.findContainer(pathParts[1])
		if container == nil {
			writeFakeJSON(writer, http.StatusNotFound, map[string]string{"message": "container not found"})
			return
		}
		networks := make(map[string]DockerEndpointResource, len(container.Networks))
		for name, endpoint := range container.Networks {
			networks[name] = endpoint
		}
		writeFakeJSON(writer, http.StatusOK, DockerContainerInspect{
			ID:    container.ID,
			Name:  "/" + container.Name,
			State: DockerContainerState{Status: "running", Running: container.Running},
			NetworkSettings: DockerNetworkSettings{
				Networks: networks,
			},
		})
		return
	}
	if len(pathParts) == 2 && request.Method == http.MethodDelete {
		engine.removeCalls++
		reference := pathParts[1]
		container := engine.findContainer(reference)
		key := reference
		if container != nil {
			key = container.Name
		}
		if engine.failRemove[key] || engine.failRemove[reference] {
			writeFakeJSON(writer, http.StatusInternalServerError, map[string]string{"message": "remove failed"})
			return
		}
		if container == nil {
			writeFakeJSON(writer, http.StatusNotFound, map[string]string{"message": "container not found"})
			return
		}
		if engine.noopRemove[key] || engine.noopRemove[reference] {
			writer.WriteHeader(http.StatusNoContent)
			return
		}
		delete(engine.containers, container.ID)
		delete(engine.containerNames, container.Name)
		writer.WriteHeader(http.StatusNoContent)
		return
	}
	if len(pathParts) == 3 && pathParts[2] == "exec" && request.Method == http.MethodPost {
		container := engine.findContainer(pathParts[1])
		if container == nil {
			writeFakeJSON(writer, http.StatusNotFound, map[string]string{"message": "container not found"})
			return
		}
		var execRequest DockerExecCreateRequest
		if err := json.NewDecoder(request.Body).Decode(&execRequest); err != nil {
			writeFakeJSON(writer, http.StatusBadRequest, map[string]string{"message": err.Error()})
			return
		}
		engine.nextID++
		execID := fmt.Sprintf("exec-%d", engine.nextID)
		fakeExec := &fakeDockerExec{ID: execID, ContainerID: container.ID, Request: execRequest, ExitCode: 0, Stdout: "ok"}
		for _, argument := range execRequest.Cmd {
			switch argument {
			case "exit-124-fast":
				fakeExec.ExitCode = 124
				fakeExec.Stdout = "user timeout"
			case "exit-124-slow":
				fakeExec.ExitCode = 124
				fakeExec.Delay = 60 * time.Millisecond
			case "exit-7":
				fakeExec.ExitCode = 7
				fakeExec.Stderr = "boom"
			}
		}
		engine.execs[execID] = fakeExec
		engine.execRequests = append(engine.execRequests, execRequest)
		container.ExecRequests = append(container.ExecRequests, execRequest)
		writeFakeJSON(writer, http.StatusCreated, DockerExecCreateResponse{ID: execID})
		return
	}
	writeFakeJSON(writer, http.StatusNotFound, map[string]string{"message": "unknown container endpoint"})
}

func (engine *fakeDockerEngine) serveExec(writer http.ResponseWriter, request *http.Request, pathParts []string) {
	if len(pathParts) == 3 && pathParts[2] == "start" && request.Method == http.MethodPost {
		engine.mutex.Lock()
		fakeExec := engine.execs[pathParts[1]]
		engine.mutex.Unlock()
		if fakeExec == nil {
			writeFakeJSON(writer, http.StatusNotFound, map[string]string{"message": "exec not found"})
			return
		}
		var startRequest DockerExecStartRequest
		_ = json.NewDecoder(request.Body).Decode(&startRequest)
		if fakeExec.Delay > 0 {
			time.Sleep(fakeExec.Delay)
		}
		hijacker, ok := writer.(http.Hijacker)
		if !ok {
			writeFakeJSON(writer, http.StatusInternalServerError, map[string]string{"message": "hijack unsupported"})
			return
		}
		connection, buffered, err := hijacker.Hijack()
		if err != nil {
			return
		}
		_, _ = buffered.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
		if fakeExec.Stdout != "" {
			writeFakeStreamFrame(buffered, 1, []byte(fakeExec.Stdout))
		}
		if fakeExec.Stderr != "" {
			writeFakeStreamFrame(buffered, 2, []byte(fakeExec.Stderr))
		}
		_ = buffered.Flush()
		_ = connection.Close()
		return
	}
	if len(pathParts) == 3 && pathParts[2] == "json" && request.Method == http.MethodGet {
		engine.mutex.Lock()
		fakeExec := engine.execs[pathParts[1]]
		engine.mutex.Unlock()
		if fakeExec == nil {
			writeFakeJSON(writer, http.StatusNotFound, map[string]string{"message": "exec not found"})
			return
		}
		writeFakeJSON(writer, http.StatusOK, DockerExecInspect{ID: fakeExec.ID, Running: false, ExitCode: fakeExec.ExitCode, ContainerID: fakeExec.ContainerID})
		return
	}
	writeFakeJSON(writer, http.StatusNotFound, map[string]string{"message": "unknown exec endpoint"})
}

func (engine *fakeDockerEngine) findNetwork(nameOrID string) *DockerNetworkResource {
	if network := engine.networks[nameOrID]; network != nil {
		return network
	}
	if id := engine.networkNames[nameOrID]; id != "" {
		return engine.networks[id]
	}
	return nil
}

func (engine *fakeDockerEngine) findContainer(nameOrID string) *fakeDockerContainer {
	if container := engine.containers[nameOrID]; container != nil {
		return container
	}
	if id := engine.containerNames[nameOrID]; id != "" {
		return engine.containers[id]
	}
	return nil
}

func fakeNetworkAddress(network *DockerNetworkResource, host int) string {
	if network == nil || len(network.IPAM.Config) == 0 {
		return ""
	}
	prefix, err := netip.ParsePrefix(network.IPAM.Config[0].Subnet)
	if err != nil {
		return ""
	}
	address := prefix.Addr()
	for step := 0; step < host; step++ {
		address = address.Next()
	}
	return address.String()
}

func labelFilterValue(raw, label string) string {
	if raw == "" {
		return ""
	}
	var filters map[string][]string
	if json.Unmarshal([]byte(raw), &filters) != nil {
		return ""
	}
	for _, value := range filters["label"] {
		key, expected, found := strings.Cut(value, "=")
		if found && key == label {
			return expected
		}
	}
	return ""
}

func writeFakeJSON(writer http.ResponseWriter, status int, payload any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(payload)
}

func writeFakeStreamFrame(writer *bufio.ReadWriter, streamType byte, content []byte) {
	header := make([]byte, 8)
	header[0] = streamType
	binary.BigEndian.PutUint32(header[4:], uint32(len(content)))
	_, _ = writer.Write(header)
	_, _ = writer.Write(content)
}

func (engine *fakeDockerEngine) containerSnapshot(name string) (DockerContainerCreateRequest, bool) {
	engine.mutex.Lock()
	defer engine.mutex.Unlock()
	container := engine.findContainer(name)
	if container == nil {
		return DockerContainerCreateRequest{}, false
	}
	return container.Request, true
}

func (engine *fakeDockerEngine) containerCount() int {
	engine.mutex.Lock()
	defer engine.mutex.Unlock()
	return len(engine.containers)
}

func (engine *fakeDockerEngine) lastExecRequest() (DockerExecCreateRequest, bool) {
	engine.mutex.Lock()
	defer engine.mutex.Unlock()
	if len(engine.execRequests) == 0 {
		return DockerExecCreateRequest{}, false
	}
	return engine.execRequests[len(engine.execRequests)-1], true
}

func (engine *fakeDockerEngine) networkSnapshot(name string) (DockerNetworkResource, bool) {
	engine.mutex.Lock()
	defer engine.mutex.Unlock()
	network := engine.findNetwork(name)
	if network == nil {
		return DockerNetworkResource{}, false
	}
	return *network, true
}

func (engine *fakeDockerEngine) totalRemoveCalls() int {
	engine.mutex.Lock()
	defer engine.mutex.Unlock()
	return engine.removeCalls
}

func newTestRunner(t *testing.T, configure func(*RunnerConfig)) (*Runner, *fakeDockerEngine, *RunnerClient) {
	t.Helper()
	engine := newFakeDockerEngine()
	engine.addNetwork(DefaultEgressNetwork, "bridge", false, "172.20.0.0/24", "172.20.0.1")
	engine.addNetwork(DefaultCaptureNetwork, "bridge", true, "172.21.0.0/24", "172.21.0.1")
	engine.addNetwork("bridge", "bridge", false, "172.17.0.0/16", "172.17.0.1")
	socketPath := engine.startTestServer(t)
	workspaceRoot := t.TempDir()
	config := RunnerConfig{
		Token:         "runner-secret",
		Docker:        NewDockerClient(socketPath),
		WorkerImage:   "imtrex-worker:test",
		ProxyImage:    "imtrex-egress-proxy:test",
		WorkspaceRoot: workspaceRoot,
		AuditRoot:     filepath.Join(workspaceRoot, "egress"),
	}
	if configure != nil {
		configure(&config)
	}
	runner, err := NewRunner(config)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	server := httptest.NewServer(runner.Handler())
	t.Cleanup(server.Close)
	client, err := NewRunnerClient(RunnerClientConfig{BaseURL: server.URL, Token: "runner-secret"})
	if err != nil {
		t.Fatalf("NewRunnerClient: %v", err)
	}
	return runner, engine, client
}

func parseRunnerError(t *testing.T, err error) *RunnerError {
	t.Helper()
	var runnerErr *RunnerError
	if !errors.As(err, &runnerErr) {
		t.Fatalf("expected RunnerError, got %T %v", err, err)
	}
	return runnerErr
}

func TestRunnerAuthAndForbiddenEnvironment(t *testing.T) {
	_, engine, validClient := newTestRunner(t, nil)
	invalidClient, err := NewRunnerClient(RunnerClientConfig{BaseURL: "http://" + strings.TrimPrefix(singleTestServerURL(validClient), "http://"), Token: "wrong-token"})
	if err != nil {
		t.Fatalf("NewRunnerClient invalid: %v", err)
	}
	if _, err := invalidClient.Health(context.Background()); err == nil {
		t.Fatal("invalid token health succeeded")
	} else if runnerErr := parseRunnerError(t, err); runnerErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("invalid token status = %d, want 401", runnerErr.StatusCode)
	}
	if health, err := validClient.Health(context.Background()); err != nil || !health.OK {
		t.Fatalf("valid health = %+v err=%v", health, err)
	}
	forbidden := []string{
		"PATH", "LD_PRELOAD", "HTTP_PROXY", "ALL_PROXY", "BASH_ENV", "ENV",
		"SHELLOPTS", "PS4", "NODE_OPTIONS", "PERL5OPT", "PYTHONSTARTUP",
	}
	for _, name := range forbidden {
		_, err := validClient.Exec(context.Background(), ExecRequest{
			TaskID:  1,
			Command: []string{"echo", "hello"},
			Env:     map[string]string{name: "injected"},
		})
		if err == nil {
			t.Fatalf("forbidden env %s was accepted", name)
		}
		runnerErr := parseRunnerError(t, err)
		if runnerErr.StatusCode != http.StatusBadRequest {
			t.Fatalf("forbidden env %s status = %d, want 400", name, runnerErr.StatusCode)
		}
	}
	if engine.containerCount() != 0 {
		t.Fatalf("forbidden env created %d containers", engine.containerCount())
	}
}

func singleTestServerURL(client *RunnerClient) string {
	return client.baseURL
}

func TestRunnerExecProvisionsHardenedSandbox(t *testing.T) {
	caPath := filepath.Join(t.TempDir(), "capture-ca.pem")
	if err := os.WriteFile(caPath, []byte("test-ca"), 0o600); err != nil {
		t.Fatalf("write CA: %v", err)
	}
	_, engine, client := newTestRunner(t, func(config *RunnerConfig) {
		config.CaptureUpstream = "http://imtrex:8788"
		config.CaptureToken = "capture-secret"
		config.CaptureCAPath = caPath
	})
	policy := &EgressPolicy{
		Domains:  []string{"example.com"},
		Networks: []string{"93.184.216.0/24"},
	}
	response, err := client.ExecTask(context.Background(), ExecRequest{
		TaskID:        7,
		Command:       []string{"echo", "hello"},
		Env:           map[string]string{"FOO": "bar"},
		WorkingDir:    "/workspace/i1",
		TimeoutMillis: 1000,
	}, policy)
	if err != nil {
		t.Fatalf("ExecTask: %v", err)
	}
	if response.ExitCode != 0 || response.Stdout != "ok" || response.TimedOut {
		t.Fatalf("response = %+v", response)
	}
	sort.Strings(response.ProxyHosts)
	for _, expected := range []string{"egress-proxy:1080", "egress-proxy:3128"} {
		found := false
		for _, host := range response.ProxyHosts {
			if host == expected {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("proxy_hosts missing %s: %v", expected, response.ProxyHosts)
		}
	}

	taskNetwork, ok := engine.networkSnapshot("imtrex-task-7")
	if !ok || !taskNetwork.Internal || taskNetwork.Driver != "bridge" {
		t.Fatalf("task network = %+v ok=%v", taskNetwork, ok)
	}
	proxyRequest, ok := engine.containerSnapshot("imtrex-egress-proxy-7")
	if !ok {
		t.Fatal("egress proxy container missing")
	}
	if proxyRequest.Image != "imtrex-egress-proxy:test" || proxyRequest.User != WorkerUser {
		t.Fatalf("proxy image/user = %q %q", proxyRequest.Image, proxyRequest.User)
	}
	if !proxyRequest.HostConfig.ReadonlyRootfs || strings.Join(proxyRequest.HostConfig.CapDrop, ",") != "ALL" {
		t.Fatalf("proxy hardening = %+v", proxyRequest.HostConfig)
	}
	proxyEnv := environmentMap(proxyRequest.Env)
	if !strings.Contains(proxyEnv[TaskNeverCIDRsEnv], "172.20.0.0/24") ||
		!strings.Contains(proxyEnv[TaskNeverCIDRsEnv], "172.21.0.0/24") ||
		!strings.Contains(proxyEnv[TaskNeverCIDRsEnv], "172.30.") ||
		!strings.Contains(proxyEnv[TaskNeverCIDRsEnv], "172.17.0.1/32") {
		t.Fatalf("never CIDRs = %q", proxyEnv[TaskNeverCIDRsEnv])
	}
	if !strings.Contains(proxyEnv[TaskScopeEnv], "domain:example.com") ||
		!strings.Contains(proxyEnv[TaskScopeEnv], "cidr:93.184.216.0/24") {
		t.Fatalf("task scope env = %q", proxyEnv[TaskScopeEnv])
	}
	if proxyEnv[CaptureUpstreamEnv] != "http://imtrex:8788" || proxyEnv[CaptureTokenEnv] != "capture-secret" {
		t.Fatalf("capture env = %q %q", proxyEnv[CaptureUpstreamEnv], proxyEnv[CaptureTokenEnv])
	}
	if !strings.HasSuffix(proxyEnv["IMTREX_EGRESS_AUDIT_PATH"], "/egress.jsonl") {
		t.Fatalf("proxy audit env = %q", proxyEnv["IMTREX_EGRESS_AUDIT_PATH"])
	}
	caMountFound := false
	auditMountFound := false
	for _, mount := range proxyRequest.HostConfig.Mounts {
		if mount.Target == proxyAuditMountTarget {
			auditMountFound = !mount.ReadOnly
		}
		if mount.Target == proxyCaptureCAMountTarget && mount.ReadOnly && mount.Source == caPath {
			caMountFound = true
		}
	}
	if !auditMountFound || !caMountFound {
		t.Fatalf("proxy mounts = %+v", proxyRequest.HostConfig.Mounts)
	}

	workerRequest, ok := engine.containerSnapshot("imtrex-worker-7")
	if !ok {
		t.Fatal("worker container missing")
	}
	if workerRequest.Image != "imtrex-worker:test" || workerRequest.User != WorkerUser {
		t.Fatalf("worker image/user = %q %q", workerRequest.Image, workerRequest.User)
	}
	if !workerRequest.HostConfig.ReadonlyRootfs || strings.Join(workerRequest.HostConfig.CapDrop, ",") != "ALL" || workerRequest.HostConfig.Privileged {
		t.Fatalf("worker hardening = %+v", workerRequest.HostConfig)
	}
	if workerRequest.HostConfig.NetworkMode != taskNetwork.Name {
		t.Fatalf("worker network = %q, want %q", workerRequest.HostConfig.NetworkMode, taskNetwork.Name)
	}
	if len(workerRequest.HostConfig.Mounts) != 1 || workerRequest.HostConfig.Mounts[0].Target != workerWorkspaceMountTarget || workerRequest.HostConfig.Mounts[0].ReadOnly {
		t.Fatalf("worker mounts = %+v", workerRequest.HostConfig.Mounts)
	}
	workerEnv := environmentMap(workerRequest.Env)
	for _, proxyName := range []string{"HTTP_PROXY", "HTTPS_PROXY"} {
		if workerEnv[proxyName] != "http://egress-proxy:3128" {
			t.Fatalf("worker %s = %q", proxyName, workerEnv[proxyName])
		}
	}
	if workerEnv["ALL_PROXY"] != "socks5://egress-proxy:1080" {
		t.Fatalf("worker ALL_PROXY = %q", workerEnv["ALL_PROXY"])
	}
	execRequest, ok := engine.lastExecRequest()
	if !ok {
		t.Fatal("exec request missing")
	}
	if len(execRequest.Cmd) != 5 || execRequest.Cmd[0] != "/usr/bin/timeout" || execRequest.Cmd[2] != "1.000s" || execRequest.Cmd[3] != "echo" || execRequest.Cmd[4] != "hello" {
		t.Fatalf("exec cmd = %v", execRequest.Cmd)
	}
	if execRequest.WorkingDir != "/workspace/i1" {
		t.Fatalf("exec working dir = %q", execRequest.WorkingDir)
	}
	execEnv := environmentMap(execRequest.Env)
	if execEnv["FOO"] != "bar" {
		t.Fatalf("exec env missing FOO: %v", execRequest.Env)
	}
	for _, reserved := range []string{TaskDomainsEnv, TaskCIDRsEnv, TaskDNSEnv, TaskNeverCIDRsEnv, TaskScopeEnv, CaptureUpstreamEnv, CaptureTokenEnv} {
		if _, found := execEnv[reserved]; found {
			t.Fatalf("exec env leaked reserved %s", reserved)
		}
	}
	workspacePath := filepath.Join(runnerWorkspaceRoot(t, engine), "tasks", "7")
	if _, err := os.Stat(workspacePath); err != nil {
		t.Fatalf("task workspace missing: %v", err)
	}
}

func runnerWorkspaceRoot(t *testing.T, engine *fakeDockerEngine) string {
	t.Helper()
	workerRequest, ok := engine.containerSnapshot("imtrex-worker-7")
	if !ok {
		t.Fatal("worker missing")
	}
	return filepath.Dir(filepath.Dir(workerRequest.HostConfig.Mounts[0].Source))
}

func environmentMap(entries []string) map[string]string {
	out := make(map[string]string, len(entries))
	for _, entry := range entries {
		key, value, found := strings.Cut(entry, "=")
		if found {
			out[key] = value
		}
	}
	return out
}

func TestRunnerTimeoutExit124Semantics(t *testing.T) {
	_, engine, client := newTestRunner(t, nil)
	quick, err := client.ExecTask(context.Background(), ExecRequest{
		TaskID:        11,
		Command:       []string{"echo", "exit-124-fast"},
		TimeoutMillis: 5000,
	}, nil)
	if err != nil {
		t.Fatalf("fast exec: %v", err)
	}
	if quick.ExitCode != 124 || quick.TimedOut {
		t.Fatalf("fast 124 response = %+v, want exit 124 with timed_out=false", quick)
	}
	if _, ok := engine.containerSnapshot("imtrex-worker-11"); !ok {
		t.Fatal("worker container destroyed by early exit 124")
	}
	if engine.totalRemoveCalls() != 0 {
		t.Fatalf("early exit 124 triggered %d removals", engine.totalRemoveCalls())
	}

	slow, err := client.ExecTask(context.Background(), ExecRequest{
		TaskID:        11,
		Command:       []string{"echo", "exit-124-slow"},
		TimeoutMillis: 25,
	}, nil)
	if err != nil {
		t.Fatalf("slow exec: %v", err)
	}
	if slow.ExitCode != 124 || !slow.TimedOut {
		t.Fatalf("slow 124 response = %+v, want timed_out=true", slow)
	}
}

func TestRunnerCleanupVerifiesRemoval(t *testing.T) {
	_, engine, client := newTestRunner(t, nil)
	if _, err := client.ExecTask(context.Background(), ExecRequest{TaskID: 5, Command: []string{"echo", "hello"}}, nil); err != nil {
		t.Fatalf("setup exec: %v", err)
	}
	engine.mutex.Lock()
	engine.noopRemove["imtrex-worker-5"] = true
	engine.mutex.Unlock()
	if err := client.Delete(context.Background(), 5); err == nil {
		t.Fatal("delete succeeded although worker removal was not verified")
	} else if runnerErr := parseRunnerError(t, err); runnerErr.StatusCode != http.StatusInternalServerError {
		t.Fatalf("delete status = %d, want 500", runnerErr.StatusCode)
	}
	if _, ok := engine.containerSnapshot("imtrex-worker-5"); !ok {
		t.Fatal("worker disappeared despite noop removal")
	}
	engine.mutex.Lock()
	engine.noopRemove["imtrex-worker-5"] = false
	engine.mutex.Unlock()
	if err := client.Delete(context.Background(), 5); err != nil {
		t.Fatalf("delete retry: %v", err)
	}
	if engine.containerCount() != 0 {
		t.Fatalf("containers left after delete: %d", engine.containerCount())
	}
	if _, ok := engine.networkSnapshot("imtrex-task-5"); ok {
		t.Fatal("task network left after delete")
	}
	if err := client.Kill(context.Background(), 5); err != nil {
		t.Fatalf("kill already-clean task: %v", err)
	}
}

func TestRunnerCleanupStaleProxyContainers(t *testing.T) {
	runner, engine, _ := newTestRunner(t, nil)
	engine.mutex.Lock()
	engine.containers["stale-proxy"] = &fakeDockerContainer{
		ID:   "stale-proxy",
		Name: "imtrex-egress-proxy-99",
		Request: DockerContainerCreateRequest{Labels: map[string]string{
			containerRoleLabel:    containerProxyRole,
			managedContainerLabel: "true",
		}},
		Networks: map[string]DockerEndpointResource{},
	}
	engine.containerNames["imtrex-egress-proxy-99"] = "stale-proxy"
	engine.containers["stale-worker"] = &fakeDockerContainer{
		ID:   "stale-worker",
		Name: "imtrex-worker-99",
		Request: DockerContainerCreateRequest{Labels: map[string]string{
			containerRoleLabel:    containerWorkerRole,
			managedContainerLabel: "true",
		}},
		Networks: map[string]DockerEndpointResource{},
	}
	engine.containerNames["imtrex-worker-99"] = "stale-worker"
	engine.mutex.Unlock()
	if err := runner.CleanupStale(context.Background()); err != nil {
		t.Fatalf("CleanupStale: %v", err)
	}
	if _, ok := engine.containerSnapshot("imtrex-egress-proxy-99"); ok {
		t.Fatal("stale proxy container was not removed")
	}
	if _, ok := engine.containerSnapshot("imtrex-worker-99"); !ok {
		t.Fatal("stale worker container was removed by proxy cleanup")
	}
}

func TestEgressHTTPClientPolicyRedirectsAndProxyHop(t *testing.T) {
	policy := &EgressPolicy{
		Domains:  []string{"allowed.test"},
		Resolver: newFakeResolver(map[string][]string{"allowed.test": {"93.184.216.34"}, "denied.test": {"93.184.216.35"}}, nil),
	}
	var requestedPaths []string
	var serverURL string
	targetServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requestedPaths = append(requestedPaths, request.URL.Path)
		if request.URL.Path == "/redirect" {
			http.Redirect(writer, request, "http://denied.test:"+strings.TrimPrefix(serverURL, "http://127.0.0.1:")+"/secret", http.StatusFound)
			return
		}
		_, _ = io.WriteString(writer, "ok")
	}))
	defer targetServer.Close()
	serverURL = targetServer.URL
	parsedTarget, _ := url.Parse(targetServer.URL)
	var dialedAddresses []string
	client, err := NewEgressHTTPClient(EgressHTTPOptions{
		Policy: policy,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			dialedAddresses = append(dialedAddresses, address)
			var dialer net.Dialer
			return dialer.DialContext(ctx, "tcp", targetServer.Listener.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("NewEgressHTTPClient: %v", err)
	}
	if !client.transport.DisableKeepAlives {
		t.Fatal("keep-alives must be disabled so every request re-checks at dial time")
	}
	request, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://allowed.test:"+parsedTarget.Port()+"/ok", nil)
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("allowed request: %v", err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if len(dialedAddresses) != 1 || !strings.HasPrefix(dialedAddresses[0], "93.184.216.34:") {
		t.Fatalf("dialed addresses = %v, want pinned verified IP", dialedAddresses)
	}
	redirectRequest, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://allowed.test:"+parsedTarget.Port()+"/redirect", nil)
	_, err = client.Do(redirectRequest)
	var denied *EgressDeniedError
	if !errors.As(err, &denied) || denied.Decision.Reason != ReasonNotApproved {
		t.Fatalf("redirect error = %v, want EgressDeniedError not_approved", err)
	}
	for _, requestedPath := range requestedPaths {
		if requestedPath == "/secret" {
			t.Fatal("denied redirect target was requested")
		}
	}

	proxyServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = io.WriteString(writer, "proxied")
	}))
	defer proxyServer.Close()
	proxyClient, err := NewEgressHTTPClient(EgressHTTPOptions{Policy: policy, ProxyURL: proxyServer.URL})
	if err != nil {
		t.Fatalf("proxy NewEgressHTTPClient: %v", err)
	}
	proxyRequest, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://allowed.test/hello", nil)
	proxyResponse, err := proxyClient.Do(proxyRequest)
	if err != nil {
		t.Fatalf("proxy request: %v", err)
	}
	body, _ := io.ReadAll(proxyResponse.Body)
	_ = proxyResponse.Body.Close()
	if string(body) != "proxied" {
		t.Fatalf("proxy body = %q", body)
	}
}

func TestReadEgressAuditNewestFirst(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "egress.jsonl")
	var lines strings.Builder
	for index := 0; index < 15; index++ {
		decision := EgressDecision{
			Timestamp: time.Unix(int64(1700000000+index), 0).UTC(),
			Host:      fmt.Sprintf("host%d.test", index),
			Port:      443,
			Protocol:  ProtocolHTTP,
			Decision:  DecisionDeny,
			Reason:    ReasonNotApproved,
		}
		encoded, _ := json.Marshal(decision)
		lines.Write(encoded)
		lines.WriteByte('\n')
	}
	if err := os.WriteFile(auditPath, []byte(lines.String()), 0o600); err != nil {
		t.Fatalf("write audit: %v", err)
	}
	report := ReadEgressAudit(auditPath, 10)
	if !report.Exists || report.SizeBytes <= 0 || report.ModifiedAt == nil || report.Error != "" {
		t.Fatalf("report metadata = %+v", report)
	}
	if len(report.Decisions) != 10 {
		t.Fatalf("decisions = %d, want 10", len(report.Decisions))
	}
	if report.Decisions[0].Host != "host14.test" || report.Decisions[9].Host != "host5.test" {
		t.Fatalf("decision order = %q .. %q", report.Decisions[0].Host, report.Decisions[9].Host)
	}
	missing := ReadEgressAudit(filepath.Join(t.TempDir(), "missing.jsonl"), 10)
	if missing.Exists || missing.Error != "" || len(missing.Decisions) != 0 {
		t.Fatalf("missing report = %+v", missing)
	}
}

func TestRunnerRejectsMalformedRequests(t *testing.T) {
	_, engine, client := newTestRunner(t, nil)
	if _, err := client.Exec(context.Background(), ExecRequest{TaskID: 0, Command: []string{"echo"}}); err == nil {
		t.Fatal("invalid task id accepted")
	} else if runnerErr := parseRunnerError(t, err); runnerErr.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid task id status = %d", runnerErr.StatusCode)
	}
	if _, err := client.Exec(context.Background(), ExecRequest{TaskID: 1, Command: []string{"echo", "hi"}, WorkingDir: "/etc"}); err == nil {
		t.Fatal("working dir outside workspace accepted")
	} else if runnerErr := parseRunnerError(t, err); runnerErr.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid working dir status = %d", runnerErr.StatusCode)
	}
	if engine.containerCount() != 0 {
		t.Fatalf("malformed request created containers: %d", engine.containerCount())
	}
}
