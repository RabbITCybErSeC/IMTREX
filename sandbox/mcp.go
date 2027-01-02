package sandbox

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
)

const (
	DefaultMCPContainerPrefix       = "imtrex-mcp-"
	containerMCPRole                = "mcp"
	containerMCPProfileLabel        = "imtrex.sandbox.mcp_profile"
	mcpTempDirectoryOptions         = "rw,noexec,nosuid,size=32m"
	mcpDefaultPidsLimit       int64 = 256
)

// MCPContainerProfile is an administrator-owned task-scoped stdio MCP profile.
// Agents only reference a profile by name; they never supply image or command.
type MCPContainerProfile struct {
	Name             string            `json:"name"`
	Image            string            `json:"image"`
	Command          []string          `json:"command"`
	MemoryLimitBytes int64             `json:"memory_limit_bytes,omitempty"`
	MemoryBytes      int64             `json:"memory_bytes,omitempty"`
	Memory           int64             `json:"memory,omitempty"`
	MemoryLimit      int64             `json:"memory_limit,omitempty"`
	MemoryLimitMB    int64             `json:"memory_limit_mb,omitempty"`
	MemoryLimitMiB   int64             `json:"memory_limit_mib,omitempty"`
	Env              map[string]string `json:"env,omitempty"`
}

// MCPContainer is one running task-scoped MCP sidecar owned by the runner.
type MCPContainer struct {
	ID          string
	Name        string
	TaskID      int64
	ProfileName string
}

// MCPContainerManager exposes administrator-defined profiles to callers that
// may only select a profile by name.
type MCPContainerManager struct {
	runner   *Runner
	mutex    sync.RWMutex
	profiles map[string]MCPContainerProfile
}

type taskContextKey struct{}

// WithTaskID marks a context with the task that is assembling task-scoped MCP tools.
func WithTaskID(ctx context.Context, taskID string) context.Context {
	return context.WithValue(ctx, taskContextKey{}, taskID)
}

// TaskIDFromContext returns the task id attached by WithTaskID, or 0.
func TaskIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	taskID, _ := ctx.Value(taskContextKey{}).(string)
	return taskID
}

// NewMCPContainerManager validates and registers administrator-owned profiles.
func NewMCPContainerManager(runner *Runner, profiles []MCPContainerProfile) (*MCPContainerManager, error) {
	if runner == nil {
		return nil, errors.New("sandbox runner is required")
	}
	registered := make(map[string]MCPContainerProfile, len(profiles))
	for _, profile := range profiles {
		normalized, err := normalizeMCPContainerProfile(profile)
		if err != nil {
			return nil, err
		}
		if _, exists := registered[normalized.Name]; exists {
			return nil, fmt.Errorf("duplicate MCP container profile %q", normalized.Name)
		}
		registered[normalized.Name] = normalized
	}
	return &MCPContainerManager{runner: runner, profiles: registered}, nil
}

// ProfileNames returns the registered profile names in stable order.
func (manager *MCPContainerManager) ProfileNames() []string {
	manager.mutex.RLock()
	defer manager.mutex.RUnlock()
	names := make([]string, 0, len(manager.profiles))
	for name := range manager.profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Start launches one registered profile for a task.
func (manager *MCPContainerManager) Start(ctx context.Context, taskID int64, profileName string) (*MCPContainer, error) {
	manager.mutex.RLock()
	profile, ok := manager.profiles[strings.TrimSpace(profileName)]
	manager.mutex.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unknown MCP container profile %q", profileName)
	}
	return manager.runner.StartMCPContainer(ctx, taskID, profile)
}

// Pause removes the task sandbox after verifying container and network removal.
func (manager *MCPContainerManager) Pause(ctx context.Context, taskID int64) error {
	return manager.runner.Kill(ctx, taskID)
}

// Delete removes the task's MCP containers and the rest of its sandbox.
func (manager *MCPContainerManager) Delete(ctx context.Context, taskID int64) error {
	return manager.runner.Delete(ctx, taskID)
}

// StartMCPContainer launches an administrator-supplied profile attached to the
// task workspace and internal task network.
func (runner *Runner) StartMCPContainer(ctx context.Context, taskID int64, profile MCPContainerProfile) (*MCPContainer, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("%w: task_id must be positive", ErrInvalidRequest)
	}
	normalized, err := normalizeMCPContainerProfile(profile)
	if err != nil {
		return nil, err
	}
	task := runner.taskState(taskID)
	task.mutex.Lock()
	freshTask := task.workerContainerID == ""
	settings := task.settings
	digest := task.policyDigest
	if task.workerContainerID == "" || digest == "" {
		settings, err = runner.resolveTaskSettings(nil, parsedExecEnvironment{})
		if err != nil {
			task.mutex.Unlock()
			return nil, err
		}
		digest = policySettingsDigest(settings)
	}
	if err := runner.ensureTaskLocked(ctx, task, taskID, settings, digest); err != nil {
		task.mutex.Unlock()
		return nil, err
	}
	networkName := task.taskNetworkName
	workspacePath := task.workspacePath
	task.mutex.Unlock()
	if strings.TrimSpace(networkName) == "" || strings.TrimSpace(workspacePath) == "" {
		return nil, errors.New("task sandbox workspace or network is missing")
	}
	container, startErr := runner.createTaskMCPContainer(ctx, taskID, normalized, networkName, workspacePath)
	if startErr != nil && freshTask {
		task.mutex.Lock()
		rollbackErr := runner.cleanupTaskLocked(taskID, task)
		task.mutex.Unlock()
		if rollbackErr != nil {
			return nil, errors.Join(startErr, fmt.Errorf("rollback task sandbox after MCP start failure: %w", rollbackErr))
		}
	}
	return container, startErr
}

// CleanupMCPContainers verifies that every MCP container for a task is gone.
func (runner *Runner) CleanupMCPContainers(ctx context.Context, taskID int64) error {
	if taskID <= 0 {
		return fmt.Errorf("%w: task_id must be positive", ErrInvalidRequest)
	}
	task := runner.taskState(taskID)
	task.mutex.Lock()
	defer task.mutex.Unlock()
	return runner.removeTaskMCPContainers(ctx, taskID)
}

// RemoveTaskMCPContainers is an alias for CleanupMCPContainers.
func (runner *Runner) RemoveTaskMCPContainers(ctx context.Context, taskID int64) error {
	return runner.CleanupMCPContainers(ctx, taskID)
}

// ValidateMCPContainerProfile checks the administrator-owned profile fields.
func ValidateMCPContainerProfile(profile MCPContainerProfile) error {
	_, err := normalizeMCPContainerProfile(profile)
	return err
}

func normalizeMCPContainerProfile(profile MCPContainerProfile) (MCPContainerProfile, error) {
	normalized := profile
	normalized.Name = strings.TrimSpace(profile.Name)
	normalized.Image = strings.TrimSpace(profile.Image)
	if normalized.Name == "" {
		return MCPContainerProfile{}, errors.New("MCP container profile name is required")
	}
	if len(normalized.Name) > 64 {
		return MCPContainerProfile{}, errors.New("MCP container profile name is too long")
	}
	for _, character := range normalized.Name {
		valid := character >= 'a' && character <= 'z' ||
			character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' ||
			character == '-' || character == '_' || character == '.'
		if !valid {
			return MCPContainerProfile{}, fmt.Errorf("MCP container profile name %q contains an invalid character", normalized.Name)
		}
	}
	if normalized.Image == "" {
		return MCPContainerProfile{}, errors.New("MCP container profile image is required")
	}
	if strings.ContainsAny(normalized.Image, " \t\r\n\x00") {
		return MCPContainerProfile{}, fmt.Errorf("MCP container profile image %q is invalid", normalized.Image)
	}
	if len(profile.Command) == 0 || strings.TrimSpace(profile.Command[0]) == "" {
		return MCPContainerProfile{}, errors.New("MCP container profile command is required")
	}
	normalized.Command = append([]string(nil), profile.Command...)
	for _, argument := range normalized.Command {
		if strings.ContainsRune(argument, '\x00') {
			return MCPContainerProfile{}, errors.New("MCP container profile command contains a NUL byte")
		}
	}
	memoryLimit := profile.MemoryLimitBytes
	if memoryLimit <= 0 {
		memoryLimit = profile.MemoryBytes
	}
	if memoryLimit <= 0 {
		memoryLimit = profile.Memory
	}
	if memoryLimit <= 0 {
		memoryLimit = profile.MemoryLimit
	}
	if memoryLimit <= 0 && profile.MemoryLimitMB > 0 {
		memoryLimit = profile.MemoryLimitMB * (1 << 20)
	}
	if memoryLimit <= 0 && profile.MemoryLimitMiB > 0 {
		memoryLimit = profile.MemoryLimitMiB * (1 << 20)
	}
	if memoryLimit <= 0 {
		return MCPContainerProfile{}, errors.New("MCP container profile memory limit is required")
	}
	normalized.MemoryLimitBytes = memoryLimit
	if len(profile.Env) > 0 {
		normalized.Env = make(map[string]string, len(profile.Env))
		for name, value := range profile.Env {
			if strings.TrimSpace(name) == "" || strings.ContainsAny(name, "=\x00") {
				return MCPContainerProfile{}, fmt.Errorf("MCP container profile environment variable %q is invalid", name)
			}
			if strings.ContainsRune(value, '\x00') {
				return MCPContainerProfile{}, fmt.Errorf("MCP container profile environment variable %q contains a NUL byte", name)
			}
			normalized.Env[name] = value
		}
	}
	return normalized, nil
}
