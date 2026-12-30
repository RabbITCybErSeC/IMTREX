//go:build linux

package server

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// noFollowFlag is O_NOFOLLOW on Linux; the !linux build sets it to zero.
const noFollowFlag = syscall.O_NOFOLLOW

const execTaskEnv = "IMTREX_EXEC_TASK="

// applyChildSubreaper makes the server the reaper for orphaned task processes,
// so a daemonized grandchild is still discoverable as a descendant after its
// immediate parent exits.
func applyChildSubreaper() error {
	_, _, errno := syscall.Syscall6(
		syscall.SYS_PRCTL,
		uintptr(syscall.PR_SET_CHILD_SUBREAPER),
		1, 0, 0, 0, 0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

type taskProcess struct {
	pid      int
	parentID int
	cwd      string
	execTask string
}

// killTaskProcesses signals only descendants of this server that belong to
// taskID, identified by IMTREX_EXEC_TASK or by a cwd under tasks/<taskID>.
func killTaskProcesses(taskID, dataDir string) {
	if taskID == "" {
		return
	}
	processes := readTaskProcesses()
	children := make(map[int][]int, len(processes))
	for _, process := range processes {
		children[process.parentID] = append(children[process.parentID], process.pid)
	}
	descendants := make(map[int]bool, len(processes))
	queue := []int{os.Getpid()}
	for len(queue) > 0 {
		parent := queue[0]
		queue = queue[1:]
		for _, child := range children[parent] {
			if descendants[child] {
				continue
			}
			descendants[child] = true
			queue = append(queue, child)
		}
	}
	taskDir := ""
	if dataDir != "" {
		taskDir = filepath.Join(dataDir, "tasks", taskID)
	}
	for _, process := range processes {
		if process.pid == os.Getpid() || !descendants[process.pid] {
			continue
		}
		if !processBelongsToTask(process, taskID, taskDir) {
			continue
		}
		_ = syscall.Kill(process.pid, syscall.SIGKILL)
	}
}

func (e *Engine) killTaskProcesses(taskID string) {
	dataDir := ""
	if e != nil && e.m != nil {
		dataDir = e.m.dir
	}
	killTaskProcesses(taskID, dataDir)
}

func processBelongsToTask(process taskProcess, taskID, taskDir string) bool {
	if process.execTask == taskID {
		return true
	}
	if taskDir == "" || process.cwd == "" {
		return false
	}
	cwd := filepath.Clean(process.cwd)
	base := filepath.Clean(taskDir)
	return cwd == base || strings.HasPrefix(cwd, base+string(os.PathSeparator))
}

func readTaskProcesses() []taskProcess {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	processes := make([]taskProcess, 0, len(entries))
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		parentID, ok := readParentPID(pid)
		if !ok {
			continue
		}
		processes = append(processes, taskProcess{
			pid:      pid,
			parentID: parentID,
			cwd:      readProcCWD(pid),
			execTask: readProcExecTask(pid),
		})
	}
	return processes
}

func readParentPID(pid int) (int, bool) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, false
	}
	text := string(raw)
	closeIndex := strings.LastIndexByte(text, ')')
	if closeIndex < 0 {
		return 0, false
	}
	fields := strings.Fields(text[closeIndex+1:])
	if len(fields) < 2 {
		return 0, false
	}
	parentID, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, false
	}
	return parentID, true
}

func readProcCWD(pid int) string {
	cwd, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid))
	if err != nil {
		return ""
	}
	return cwd
}

func readProcExecTask(pid int) string {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
	if err != nil {
		return ""
	}
	for _, entry := range strings.Split(string(raw), "\x00") {
		if strings.HasPrefix(entry, execTaskEnv) {
			return strings.TrimPrefix(entry, execTaskEnv)
		}
	}
	return ""
}
