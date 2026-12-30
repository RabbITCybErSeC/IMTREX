package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultDockerSocketPath = "/var/run/docker.sock"
	maxDockerResponseBytes  = 8 << 20
	maxDockerStreamBytes    = 4 << 20
)

var (
	ErrDockerNotFound = errors.New("docker object not found")
	ErrDockerConflict = errors.New("docker object conflict")
)

// DockerClient talks to the Docker Engine HTTP API over a Unix socket.
type DockerClient struct {
	socketPath string
	httpClient *http.Client
}

// DockerError is a non-2xx Docker Engine API response.
type DockerError struct {
	StatusCode int
	Message    string
}

func (dockerErr *DockerError) Error() string {
	if dockerErr == nil {
		return ""
	}
	if dockerErr.Message == "" {
		return fmt.Sprintf("docker API status %d", dockerErr.StatusCode)
	}
	return fmt.Sprintf("docker API status %d: %s", dockerErr.StatusCode, dockerErr.Message)
}

// DockerNetworkCreateRequest is the POST /networks/create request body.
type DockerNetworkCreateRequest struct {
	Name           string            `json:"Name"`
	Driver         string            `json:"Driver"`
	Internal       bool              `json:"Internal"`
	CheckDuplicate bool              `json:"CheckDuplicate"`
	Labels         map[string]string `json:"Labels,omitempty"`
}

// DockerNetworkCreateResponse is the POST /networks/create response body.
type DockerNetworkCreateResponse struct {
	ID      string `json:"Id"`
	Warning string `json:"Warning,omitempty"`
}

// DockerIPAMConfig is one subnet/gateway allocation for a Docker network.
type DockerIPAMConfig struct {
	Subnet  string `json:"Subnet,omitempty"`
	Gateway string `json:"Gateway,omitempty"`
	IPRange string `json:"IPRange,omitempty"`
}

// DockerIPAM is the IPAM section of a Docker network.
type DockerIPAM struct {
	Driver  string             `json:"Driver,omitempty"`
	Config  []DockerIPAMConfig `json:"Config,omitempty"`
	Options map[string]string  `json:"Options,omitempty"`
}

// DockerEndpointResource is one container endpoint on a network.
type DockerEndpointResource struct {
	NetworkID   string `json:"NetworkID,omitempty"`
	EndpointID  string `json:"EndpointID,omitempty"`
	Gateway     string `json:"Gateway,omitempty"`
	IPAddress   string `json:"IPAddress,omitempty"`
	IPPrefixLen int    `json:"IPPrefixLen,omitempty"`
	MacAddress  string `json:"MacAddress,omitempty"`
}

// DockerNetworkResource is the GET /networks/{id} response body.
type DockerNetworkResource struct {
	ID         string                            `json:"Id"`
	Name       string                            `json:"Name"`
	Driver     string                            `json:"Driver"`
	Scope      string                            `json:"Scope,omitempty"`
	Internal   bool                              `json:"Internal"`
	IPAM       DockerIPAM                        `json:"IPAM"`
	Containers map[string]DockerEndpointResource `json:"Containers,omitempty"`
	Labels     map[string]string                 `json:"Labels,omitempty"`
	Options    map[string]string                 `json:"Options,omitempty"`
}

// DockerNetworkConnectRequest is the POST /networks/{id}/connect request body.
type DockerNetworkConnectRequest struct {
	Container      string                 `json:"Container"`
	EndpointConfig DockerEndpointSettings `json:"EndpointConfig"`
}

// DockerEndpointSettings is a container's endpoint configuration on a network.
type DockerEndpointSettings struct {
	Aliases []string `json:"Aliases,omitempty"`
}

// DockerMount is one bind mount in HostConfig.Mounts.
type DockerMount struct {
	Type     string `json:"Type"`
	Source   string `json:"Source"`
	Target   string `json:"Target"`
	ReadOnly bool   `json:"ReadOnly,omitempty"`
}

// DockerHostConfig is the HostConfig section of a container create request.
type DockerHostConfig struct {
	NetworkMode     string            `json:"NetworkMode,omitempty"`
	Binds           []string          `json:"Binds,omitempty"`
	Mounts          []DockerMount     `json:"Mounts,omitempty"`
	ReadonlyRootfs  bool              `json:"ReadonlyRootfs,omitempty"`
	CapDrop         []string          `json:"CapDrop,omitempty"`
	CapAdd          []string          `json:"CapAdd,omitempty"`
	SecurityOpt     []string          `json:"SecurityOpt,omitempty"`
	Tmpfs           map[string]string `json:"Tmpfs,omitempty"`
	Memory          int64             `json:"Memory,omitempty"`
	MemorySwap      int64             `json:"MemorySwap,omitempty"`
	PidsLimit       int64             `json:"PidsLimit,omitempty"`
	AutoRemove      bool              `json:"AutoRemove,omitempty"`
	Privileged      bool              `json:"Privileged,omitempty"`
	PublishAllPorts bool              `json:"PublishAllPorts,omitempty"`
}

// DockerContainerCreateRequest is the POST /containers/create request body.
type DockerContainerCreateRequest struct {
	Image      string            `json:"Image"`
	Cmd        []string          `json:"Cmd,omitempty"`
	Env        []string          `json:"Env,omitempty"`
	WorkingDir string            `json:"WorkingDir,omitempty"`
	User       string            `json:"User,omitempty"`
	Labels     map[string]string `json:"Labels,omitempty"`
	Tty        bool              `json:"Tty,omitempty"`
	OpenStdin  bool              `json:"OpenStdin,omitempty"`
	HostConfig DockerHostConfig  `json:"HostConfig"`
}

// DockerContainerCreateResponse is the POST /containers/create response body.
type DockerContainerCreateResponse struct {
	ID       string   `json:"Id"`
	Warnings []string `json:"Warnings,omitempty"`
}

// DockerContainerState is the State section of a container inspect response.
type DockerContainerState struct {
	Status     string `json:"Status,omitempty"`
	Running    bool   `json:"Running"`
	Paused     bool   `json:"Paused,omitempty"`
	Restarting bool   `json:"Restarting,omitempty"`
	OOMKilled  bool   `json:"OOMKilled,omitempty"`
	Dead       bool   `json:"Dead,omitempty"`
	Pid        int    `json:"Pid,omitempty"`
	ExitCode   int    `json:"ExitCode"`
	Error      string `json:"Error,omitempty"`
}

// DockerNetworkSettings is the NetworkSettings section of a container inspect response.
type DockerNetworkSettings struct {
	Bridge    string                            `json:"Bridge,omitempty"`
	IPAddress string                            `json:"IPAddress,omitempty"`
	Gateway   string                            `json:"Gateway,omitempty"`
	Networks  map[string]DockerEndpointResource `json:"Networks,omitempty"`
}

// DockerContainerInspect is the GET /containers/{id}/json response body.
type DockerContainerInspect struct {
	ID              string                `json:"Id"`
	Name            string                `json:"Name,omitempty"`
	State           DockerContainerState  `json:"State"`
	NetworkSettings DockerNetworkSettings `json:"NetworkSettings"`
}

// DockerContainerSummary is one entry of GET /containers/json.
type DockerContainerSummary struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names,omitempty"`
	Labels map[string]string `json:"Labels,omitempty"`
}

// DockerExecCreateRequest is the POST /containers/{id}/exec request body.
type DockerExecCreateRequest struct {
	AttachStdout bool     `json:"AttachStdout"`
	AttachStderr bool     `json:"AttachStderr"`
	Cmd          []string `json:"Cmd"`
	Env          []string `json:"Env,omitempty"`
	WorkingDir   string   `json:"WorkingDir,omitempty"`
	User         string   `json:"User,omitempty"`
	Tty          bool     `json:"Tty"`
	Detach       bool     `json:"Detach"`
}

// DockerExecCreateResponse is the POST /containers/{id}/exec response body.
type DockerExecCreateResponse struct {
	ID string `json:"Id"`
}

// DockerExecStartRequest is the POST /exec/{id}/start request body.
type DockerExecStartRequest struct {
	Detach bool `json:"Detach"`
	Tty    bool `json:"Tty"`
}

// DockerExecInspect is the GET /exec/{id}/json response body.
type DockerExecInspect struct {
	ID          string `json:"ID"`
	Running     bool   `json:"Running"`
	ExitCode    int    `json:"ExitCode"`
	Pid         int    `json:"Pid,omitempty"`
	ContainerID string `json:"ContainerID,omitempty"`
}

// NewDockerClient creates a Docker Engine HTTP client bound to one Unix socket.
func NewDockerClient(socketPath string) *DockerClient {
	socketPath = strings.TrimSpace(socketPath)
	if socketPath == "" {
		socketPath = defaultDockerSocketPath
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
		DisableCompression: true,
		MaxIdleConns:       16,
		IdleConnTimeout:    30 * time.Second,
	}
	return &DockerClient{socketPath: socketPath, httpClient: &http.Client{Transport: transport}}
}

func (client *DockerClient) do(ctx context.Context, method, path string, body any, expectedStatus ...int) ([]byte, int, error) {
	var requestBody io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, 0, fmt.Errorf("encode docker request %s %s: %w", method, path, err)
		}
		requestBody = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, "http://docker"+path, requestBody)
	if err != nil {
		return nil, 0, fmt.Errorf("build docker request %s %s: %w", method, path, err)
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.httpClient.Do(request)
	if err != nil {
		return nil, 0, fmt.Errorf("docker %s %s: %w", method, path, err)
	}
	defer response.Body.Close()
	content, readErr := io.ReadAll(io.LimitReader(response.Body, maxDockerResponseBytes+1))
	if readErr != nil {
		return nil, response.StatusCode, fmt.Errorf("read docker %s %s response: %w", method, path, readErr)
	}
	if int64(len(content)) > maxDockerResponseBytes {
		return nil, response.StatusCode, fmt.Errorf("docker %s %s response exceeds %d bytes", method, path, maxDockerResponseBytes)
	}
	if len(expectedStatus) > 0 {
		expected := false
		for _, status := range expectedStatus {
			if response.StatusCode == status {
				expected = true
				break
			}
		}
		if !expected {
			return content, response.StatusCode, dockerAPIError(response.StatusCode, content)
		}
	} else if response.StatusCode < 200 || response.StatusCode >= 300 {
		return content, response.StatusCode, dockerAPIError(response.StatusCode, content)
	}
	return content, response.StatusCode, nil
}

func dockerAPIError(statusCode int, content []byte) error {
	message := strings.TrimSpace(string(content))
	var dockerError DockerError
	if json.Unmarshal(content, &dockerError) == nil && strings.TrimSpace(dockerError.Message) != "" {
		message = dockerError.Message
	}
	if len(message) > 512 {
		message = message[:512]
	}
	switch statusCode {
	case http.StatusNotFound:
		if message != "" {
			return fmt.Errorf("%w: %s", ErrDockerNotFound, message)
		}
		return ErrDockerNotFound
	case http.StatusConflict:
		if message != "" {
			return fmt.Errorf("%w: %s", ErrDockerConflict, message)
		}
		return ErrDockerConflict
	default:
		return &DockerError{StatusCode: statusCode, Message: message}
	}
}

func decodeDockerResponse(content []byte, target any) error {
	if len(bytes.TrimSpace(content)) == 0 {
		return nil
	}
	if err := json.Unmarshal(content, target); err != nil {
		return fmt.Errorf("decode docker response: %w", err)
	}
	return nil
}

// Ping checks that the Docker Engine answers on the configured socket.
func (client *DockerClient) Ping(ctx context.Context) error {
	_, _, err := client.do(ctx, http.MethodGet, "/_ping", nil, http.StatusOK)
	return err
}

// NetworkInspect returns one network by name or id.
func (client *DockerClient) NetworkInspect(ctx context.Context, nameOrID string) (*DockerNetworkResource, error) {
	content, _, err := client.do(ctx, http.MethodGet, "/networks/"+url.PathEscape(nameOrID), nil)
	if err != nil {
		return nil, err
	}
	var network DockerNetworkResource
	if err := decodeDockerResponse(content, &network); err != nil {
		return nil, err
	}
	if network.ID == "" {
		network.ID = nameOrID
	}
	return &network, nil
}

// NetworkCreate creates one network and returns its id.
func (client *DockerClient) NetworkCreate(ctx context.Context, request DockerNetworkCreateRequest) (string, error) {
	content, _, err := client.do(ctx, http.MethodPost, "/networks/create", request, http.StatusCreated, http.StatusOK)
	if err != nil {
		return "", err
	}
	var response DockerNetworkCreateResponse
	if err := decodeDockerResponse(content, &response); err != nil {
		return "", err
	}
	if strings.TrimSpace(response.ID) == "" {
		return "", errors.New("docker network create returned an empty id")
	}
	return response.ID, nil
}

// NetworkRemove removes a network; a missing network is treated as success.
func (client *DockerClient) NetworkRemove(ctx context.Context, nameOrID string) error {
	_, _, err := client.do(ctx, http.MethodDelete, "/networks/"+url.PathEscape(nameOrID), nil, http.StatusNoContent, http.StatusOK, http.StatusNotFound)
	if errors.Is(err, ErrDockerNotFound) {
		return nil
	}
	return err
}

// NetworkList returns every Docker network visible on the socket.
func (client *DockerClient) NetworkList(ctx context.Context) ([]DockerNetworkResource, error) {
	content, _, err := client.do(ctx, http.MethodGet, "/networks", nil)
	if err != nil {
		return nil, err
	}
	var networks []DockerNetworkResource
	if err := decodeDockerResponse(content, &networks); err != nil {
		return nil, err
	}
	return networks, nil
}

// NetworkConnect attaches a container to a network with optional aliases.
func (client *DockerClient) NetworkConnect(ctx context.Context, networkID, containerID string, aliases []string) error {
	request := DockerNetworkConnectRequest{
		Container:      containerID,
		EndpointConfig: DockerEndpointSettings{Aliases: aliases},
	}
	_, _, err := client.do(ctx, http.MethodPost, "/networks/"+url.PathEscape(networkID)+"/connect", request, http.StatusOK, http.StatusCreated, http.StatusNoContent)
	return err
}

// ContainerCreate creates one container and returns its id.
func (client *DockerClient) ContainerCreate(ctx context.Context, name string, request DockerContainerCreateRequest) (string, error) {
	path := "/containers/create?name=" + url.QueryEscape(name)
	content, _, err := client.do(ctx, http.MethodPost, path, request, http.StatusCreated, http.StatusOK)
	if err != nil {
		return "", err
	}
	var response DockerContainerCreateResponse
	if err := decodeDockerResponse(content, &response); err != nil {
		return "", err
	}
	if strings.TrimSpace(response.ID) == "" {
		return "", errors.New("docker container create returned an empty id")
	}
	return response.ID, nil
}

// ContainerStart starts a container; an already-running container is accepted.
func (client *DockerClient) ContainerStart(ctx context.Context, containerID string) error {
	_, _, err := client.do(ctx, http.MethodPost, "/containers/"+url.PathEscape(containerID)+"/start", nil, http.StatusNoContent, http.StatusNotModified, http.StatusOK)
	return err
}

// ContainerRemove force-removes a container; a missing container is treated as success.
func (client *DockerClient) ContainerRemove(ctx context.Context, containerID string, force bool) error {
	path := "/containers/" + url.PathEscape(containerID)
	if force {
		path += "?force=true"
	}
	_, _, err := client.do(ctx, http.MethodDelete, path, nil, http.StatusNoContent, http.StatusOK, http.StatusNotFound)
	if errors.Is(err, ErrDockerNotFound) {
		return nil
	}
	return err
}

// ContainerInspect returns one container's state and network settings.
func (client *DockerClient) ContainerInspect(ctx context.Context, containerID string) (*DockerContainerInspect, error) {
	content, _, err := client.do(ctx, http.MethodGet, "/containers/"+url.PathEscape(containerID)+"/json", nil)
	if err != nil {
		return nil, err
	}
	var container DockerContainerInspect
	if err := decodeDockerResponse(content, &container); err != nil {
		return nil, err
	}
	if container.ID == "" {
		container.ID = containerID
	}
	return &container, nil
}

// ContainerList returns containers, optionally including stopped ones.
func (client *DockerClient) ContainerList(ctx context.Context, all bool, filters map[string][]string) ([]DockerContainerSummary, error) {
	query := url.Values{}
	if all {
		query.Set("all", "1")
	}
	if len(filters) > 0 {
		encoded, err := json.Marshal(filters)
		if err != nil {
			return nil, fmt.Errorf("encode container filters: %w", err)
		}
		query.Set("filters", string(encoded))
	}
	path := "/containers/json"
	if encodedQuery := query.Encode(); encodedQuery != "" {
		path += "?" + encodedQuery
	}
	content, _, err := client.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	var containers []DockerContainerSummary
	if err := decodeDockerResponse(content, &containers); err != nil {
		return nil, err
	}
	return containers, nil
}

// ExecCreate creates a command execution inside an existing container.
func (client *DockerClient) ExecCreate(ctx context.Context, containerID string, request DockerExecCreateRequest) (string, error) {
	content, _, err := client.do(ctx, http.MethodPost, "/containers/"+url.PathEscape(containerID)+"/exec", request, http.StatusCreated, http.StatusOK)
	if err != nil {
		return "", err
	}
	var response DockerExecCreateResponse
	if err := decodeDockerResponse(content, &response); err != nil {
		return "", err
	}
	if strings.TrimSpace(response.ID) == "" {
		return "", errors.New("docker exec create returned an empty id")
	}
	return response.ID, nil
}

// ExecStart attaches to an exec instance and collects its stdout and stderr.
func (client *DockerClient) ExecStart(ctx context.Context, execID string) (string, string, error) {
	payload, err := json.Marshal(DockerExecStartRequest{Detach: false, Tty: false})
	if err != nil {
		return "", "", fmt.Errorf("encode docker exec start: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://docker/exec/"+url.PathEscape(execID)+"/start", bytes.NewReader(payload))
	if err != nil {
		return "", "", fmt.Errorf("build docker exec start: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Upgrade", "tcp")
	response, err := client.httpClient.Do(request)
	if err != nil {
		return "", "", fmt.Errorf("docker exec start %s: %w", execID, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusSwitchingProtocols && response.StatusCode != http.StatusOK {
		content, _ := io.ReadAll(io.LimitReader(response.Body, 64<<10))
		return "", "", dockerAPIError(response.StatusCode, content)
	}
	return readDockerMultiplexedStream(response.Body, maxDockerStreamBytes)
}

// ExecInspect returns an exec instance's exit code and running state.
func (client *DockerClient) ExecInspect(ctx context.Context, execID string) (*DockerExecInspect, error) {
	content, _, err := client.do(ctx, http.MethodGet, "/exec/"+url.PathEscape(execID)+"/json", nil)
	if err != nil {
		return nil, err
	}
	var inspect DockerExecInspect
	if err := decodeDockerResponse(content, &inspect); err != nil {
		return nil, err
	}
	return &inspect, nil
}

func readDockerMultiplexedStream(reader io.Reader, maxBytes int) (string, string, error) {
	buffered := bufio.NewReader(reader)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	header := make([]byte, 8)
	for {
		headerBytes, err := io.ReadFull(buffered, header)
		if errors.Is(err, io.EOF) {
			break
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			writeCapped(&stdout, header[:headerBytes], maxBytes)
			break
		}
		if err != nil {
			return stdout.String(), stderr.String(), fmt.Errorf("read docker stream header: %w", err)
		}
		validHeader := (header[0] == 1 || header[0] == 2) && header[1] == 0 && header[2] == 0 && header[3] == 0
		if !validHeader {
			writeCapped(&stdout, header, maxBytes)
			rest, readErr := io.ReadAll(io.LimitReader(buffered, int64(maxBytes)+1))
			writeCapped(&stdout, rest, maxBytes)
			if readErr != nil {
				return stdout.String(), stderr.String(), fmt.Errorf("read raw docker stream: %w", readErr)
			}
			break
		}
		remaining := int64(binary.BigEndian.Uint32(header[4:]))
		target := &stdout
		if header[0] == 2 {
			target = &stderr
		}
		chunk := make([]byte, 32<<10)
		for remaining > 0 {
			readSize := int64(len(chunk))
			if remaining < readSize {
				readSize = remaining
			}
			read, readErr := buffered.Read(chunk[:readSize])
			if read > 0 {
				writeCapped(target, chunk[:read], maxBytes)
				remaining -= int64(read)
			}
			if readErr != nil {
				if errors.Is(readErr, io.EOF) && remaining == 0 {
					break
				}
				return stdout.String(), stderr.String(), fmt.Errorf("read docker stream payload: %w", readErr)
			}
		}
	}
	return stdout.String(), stderr.String(), nil
}

func writeCapped(buffer *bytes.Buffer, content []byte, maxBytes int) {
	if maxBytes <= 0 || buffer.Len() >= maxBytes {
		return
	}
	remaining := maxBytes - buffer.Len()
	if len(content) > remaining {
		content = content[:remaining]
	}
	_, _ = buffer.Write(content)
}
