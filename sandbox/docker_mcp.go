package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

func (runner *Runner) createTaskMCPContainer(ctx context.Context, taskID int64, profile MCPContainerProfile, networkName, workspacePath string) (*MCPContainer, error) {
	containerName := DefaultMCPContainerPrefix + strconv.FormatInt(taskID, 10) + "-" + profile.Name
	proxyHTTP := "http://" + net.JoinHostPort(runner.config.ProxyAlias, strconv.Itoa(runner.config.ProxyHTTPPort))
	proxySOCKS5 := "socks5://" + net.JoinHostPort(runner.config.ProxyAlias, strconv.Itoa(runner.config.ProxySOCKS5Port))
	environment := map[string]string{
		"HOME":           "/tmp",
		"TMPDIR":         "/tmp",
		"IMTREX_TASK_ID": strconv.FormatInt(taskID, 10),
		"HTTP_PROXY":     proxyHTTP,
		"HTTPS_PROXY":    proxyHTTP,
		"ALL_PROXY":      proxySOCKS5,
		"http_proxy":     proxyHTTP,
		"https_proxy":    proxyHTTP,
		"all_proxy":      proxySOCKS5,
	}
	for name, value := range profile.Env {
		if _, reserved := environment[name]; reserved {
			continue
		}
		environment[name] = value
	}
	labels := map[string]string{
		managedContainerLabel:    "true",
		containerRoleLabel:       containerMCPRole,
		containerTaskLabel:       strconv.FormatInt(taskID, 10),
		containerMCPProfileLabel: profile.Name,
	}
	request := DockerContainerCreateRequest{
		Image:      profile.Image,
		Cmd:        append([]string(nil), profile.Command...),
		Env:        sortedEnvironmentEntries(environment),
		WorkingDir: workerWorkspaceMountTarget,
		User:       WorkerUser,
		Labels:     labels,
		OpenStdin:  true,
		HostConfig: DockerHostConfig{
			NetworkMode:    networkName,
			Mounts:         []DockerMount{{Type: "bind", Source: workspacePath, Target: workerWorkspaceMountTarget, ReadOnly: false}},
			ReadonlyRootfs: true,
			CapDrop:        []string{"ALL"},
			SecurityOpt:    []string{"no-new-privileges:true"},
			Tmpfs:          map[string]string{"/tmp": mcpTempDirectoryOptions},
			Memory:         profile.MemoryLimitBytes,
			MemorySwap:     profile.MemoryLimitBytes,
			PidsLimit:      mcpDefaultPidsLimit,
		},
	}
	containerID, err := runner.docker.ContainerCreate(ctx, containerName, request)
	if err != nil {
		return nil, fmt.Errorf("create MCP container: %w", err)
	}
	if err := runner.docker.ContainerStart(ctx, containerID); err != nil {
		return nil, runner.rollbackMCPContainer(containerID, fmt.Errorf("start MCP container: %w", err))
	}
	inspect, err := runner.docker.ContainerInspect(ctx, containerID)
	if err != nil {
		return nil, runner.rollbackMCPContainer(containerID, fmt.Errorf("inspect MCP container: %w", err))
	}
	if _, attached := inspect.NetworkSettings.Networks[networkName]; !attached {
		return nil, runner.rollbackMCPContainer(containerID, fmt.Errorf("MCP container is not attached to task network %s", networkName))
	}
	return &MCPContainer{
		ID:          containerID,
		Name:        containerName,
		TaskID:      taskID,
		ProfileName: profile.Name,
	}, nil
}

func (runner *Runner) rollbackMCPContainer(containerID string, failure error) error {
	cleanupContext, cancel := context.WithTimeout(context.Background(), runnerCleanupTimeout)
	defer cancel()
	if cleanupErr := runner.removeContainerVerified(cleanupContext, containerID); cleanupErr != nil {
		return errors.Join(failure, fmt.Errorf("cleanup failed MCP container: %w", cleanupErr))
	}
	return failure
}

func (runner *Runner) removeTaskMCPContainers(ctx context.Context, taskID int64) error {
	containers, err := runner.docker.ContainerList(ctx, true, map[string][]string{
		"label": {containerRoleLabel + "=" + containerMCPRole},
	})
	if err != nil {
		return fmt.Errorf("list task MCP containers: %w", err)
	}
	taskText := strconv.FormatInt(taskID, 10)
	references := make([]string, 0, len(containers))
	for _, container := range containers {
		if container.Labels[containerTaskLabel] != taskText {
			continue
		}
		reference := strings.TrimSpace(container.ID)
		if reference == "" && len(container.Names) > 0 {
			reference = strings.TrimPrefix(container.Names[0], "/")
		}
		if reference != "" {
			references = append(references, reference)
		}
	}
	sort.Strings(references)
	var removalErrors []error
	for _, reference := range references {
		if err := runner.removeContainerVerified(ctx, reference); err != nil {
			removalErrors = append(removalErrors, fmt.Errorf("remove MCP container %s: %w", reference, err))
		}
	}
	return errors.Join(removalErrors...)
}
