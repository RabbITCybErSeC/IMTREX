package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMCPContainerProfileValidation(t *testing.T) {
	invalidProfiles := []MCPContainerProfile{
		{Name: "", Image: "imtrex-mcp-rea:test", Command: []string{"mcp-rea"}, MemoryLimitBytes: 64 << 20},
		{Name: "bad name", Image: "imtrex-mcp-rea:test", Command: []string{"mcp-rea"}, MemoryLimitBytes: 64 << 20},
		{Name: "rea", Image: "", Command: []string{"mcp-rea"}, MemoryLimitBytes: 64 << 20},
		{Name: "rea", Image: "imtrex-mcp-rea:test", Command: nil, MemoryLimitBytes: 64 << 20},
		{Name: "rea", Image: "imtrex-mcp-rea:test", Command: []string{"mcp-rea"}, MemoryLimitBytes: 0},
	}
	for _, profile := range invalidProfiles {
		if _, err := normalizeMCPContainerProfile(profile); err == nil {
			t.Fatalf("profile %+v was accepted", profile)
		}
	}
	normalized, err := normalizeMCPContainerProfile(MCPContainerProfile{
		Name: " rea ", Image: " imtrex-mcp-rea:test ", Command: []string{"mcp-rea"}, MemoryLimitMB: 128,
	})
	if err != nil {
		t.Fatalf("valid profile rejected: %v", err)
	}
	if normalized.Name != "rea" || normalized.MemoryLimitBytes != 128<<20 {
		t.Fatalf("normalized profile = %+v", normalized)
	}
}

func TestMCPContainerAttachesToTaskNetworkAndWorkspace(t *testing.T) {
	runner, engine, _ := newTestRunner(t, nil)
	profile := MCPContainerProfile{
		Name:             "rea",
		Image:            "imtrex-mcp-rea:test",
		Command:          []string{"mcp-rea", "--stdio"},
		MemoryLimitBytes: 128 << 20,
		Env:              map[string]string{"REA_MODE": "offline", "ALL_PROXY": "http://bypass.invalid:1"},
	}
	container, err := runner.StartMCPContainer(context.Background(), 42, profile)
	if err != nil {
		t.Fatalf("StartMCPContainer: %v", err)
	}
	if container.ID == "" || container.Name != "imtrex-mcp-42-rea" || container.ProfileName != "rea" {
		t.Fatalf("container = %+v", container)
	}
	taskNetwork, ok := engine.networkSnapshot("imtrex-task-42")
	if !ok || !taskNetwork.Internal {
		t.Fatalf("task network = %+v ok=%v", taskNetwork, ok)
	}
	request, ok := engine.containerSnapshot("imtrex-mcp-42-rea")
	if !ok {
		t.Fatal("MCP container missing")
	}
	if request.Image != "imtrex-mcp-rea:test" || request.User != WorkerUser || !request.OpenStdin {
		t.Fatalf("MCP container image/user/stdin = %q %q %v", request.Image, request.User, request.OpenStdin)
	}
	if strings.Join(request.Cmd, " ") != "mcp-rea --stdio" {
		t.Fatalf("MCP command = %v", request.Cmd)
	}
	if request.HostConfig.NetworkMode != "imtrex-task-42" {
		t.Fatalf("MCP network = %q", request.HostConfig.NetworkMode)
	}
	if request.HostConfig.Memory != 128<<20 || request.HostConfig.MemorySwap != 128<<20 || request.HostConfig.PidsLimit == 0 {
		t.Fatalf("MCP limits = memory=%d swap=%d pids=%d", request.HostConfig.Memory, request.HostConfig.MemorySwap, request.HostConfig.PidsLimit)
	}
	if !request.HostConfig.ReadonlyRootfs || strings.Join(request.HostConfig.CapDrop, ",") != "ALL" {
		t.Fatalf("MCP hardening = %+v", request.HostConfig)
	}
	if len(request.HostConfig.Mounts) != 1 || request.HostConfig.Mounts[0].Target != "/workspace" || request.HostConfig.Mounts[0].ReadOnly {
		t.Fatalf("MCP mounts = %+v", request.HostConfig.Mounts)
	}
	workspacePath := request.HostConfig.Mounts[0].Source
	if filepath.Base(workspacePath) != "42" || filepath.Base(filepath.Dir(workspacePath)) != "tasks" {
		t.Fatalf("MCP workspace source = %q", workspacePath)
	}
	if _, err := os.Stat(workspacePath); err != nil {
		t.Fatalf("task workspace missing: %v", err)
	}
	environment := environmentMap(request.Env)
	if environment["ALL_PROXY"] != "socks5://egress-proxy:1080" || environment["HTTP_PROXY"] != "http://egress-proxy:3128" {
		t.Fatalf("MCP proxy env = %q %q", environment["ALL_PROXY"], environment["HTTP_PROXY"])
	}
	if environment["REA_MODE"] != "offline" || environment["IMTREX_TASK_ID"] != "42" {
		t.Fatalf("MCP env = %v", environment)
	}
	if labels := request.Labels; labels[containerRoleLabel] != containerMCPRole || labels[containerTaskLabel] != "42" || labels[containerMCPProfileLabel] != "rea" {
		t.Fatalf("MCP labels = %v", labels)
	}
}

func TestMCPContainerManagerOnlyAllowsRegisteredProfiles(t *testing.T) {
	runner, engine, _ := newTestRunner(t, nil)
	manager, err := NewMCPContainerManager(runner, []MCPContainerProfile{
		{Name: "rea", Image: "imtrex-mcp-rea:test", Command: []string{"mcp-rea"}, MemoryLimitBytes: 64 << 20},
	})
	if err != nil {
		t.Fatalf("NewMCPContainerManager: %v", err)
	}
	if names := manager.ProfileNames(); len(names) != 1 || names[0] != "rea" {
		t.Fatalf("profile names = %v", names)
	}
	if _, err := manager.Start(context.Background(), 8, "arbitrary"); err == nil {
		t.Fatal("unknown profile was accepted")
	}
	if engine.containerCount() != 0 {
		t.Fatalf("unknown profile created %d containers", engine.containerCount())
	}
	if _, err := manager.Start(context.Background(), 8, "rea"); err != nil {
		t.Fatalf("registered profile start: %v", err)
	}
	if _, ok := engine.containerSnapshot("imtrex-mcp-8-rea"); !ok {
		t.Fatal("registered profile container missing")
	}
}

func TestMCPContainerPauseAndDeleteVerifyRemoval(t *testing.T) {
	runner, engine, client := newTestRunner(t, nil)
	manager, err := NewMCPContainerManager(runner, []MCPContainerProfile{
		{Name: "rea", Image: "imtrex-mcp-rea:test", Command: []string{"mcp-rea"}, MemoryLimitBytes: 64 << 20},
	})
	if err != nil {
		t.Fatalf("NewMCPContainerManager: %v", err)
	}
	if _, err := manager.Start(context.Background(), 17, "rea"); err != nil {
		t.Fatalf("start MCP container: %v", err)
	}
	engine.mutex.Lock()
	engine.noopRemove["imtrex-mcp-17-rea"] = true
	engine.mutex.Unlock()
	if err := manager.Pause(context.Background(), 17); err == nil {
		t.Fatal("pause succeeded although MCP container removal was not verified")
	}
	if _, ok := engine.containerSnapshot("imtrex-mcp-17-rea"); !ok {
		t.Fatal("MCP container disappeared despite noop removal")
	}
	engine.mutex.Lock()
	engine.noopRemove["imtrex-mcp-17-rea"] = false
	engine.mutex.Unlock()
	if err := manager.Pause(context.Background(), 17); err != nil {
		t.Fatalf("pause retry: %v", err)
	}
	if engine.containerCount() != 0 {
		t.Fatalf("containers left after pause: %d", engine.containerCount())
	}
	if _, ok := engine.networkSnapshot("imtrex-task-17"); ok {
		t.Fatal("task network left after pause")
	}
	if _, err := manager.Start(context.Background(), 17, "rea"); err != nil {
		t.Fatalf("restart MCP container: %v", err)
	}
	if err := manager.Delete(context.Background(), 17); err != nil {
		t.Fatalf("delete task: %v", err)
	}
	if engine.containerCount() != 0 {
		t.Fatalf("containers left after delete: %d", engine.containerCount())
	}
	if _, ok := engine.networkSnapshot("imtrex-task-17"); ok {
		t.Fatal("task network left after delete")
	}
	if err := client.Kill(context.Background(), 17); err != nil {
		t.Fatalf("kill already-clean task: %v", err)
	}
}
