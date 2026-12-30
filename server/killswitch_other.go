//go:build !linux

package server

// noFollowFlag is only available on Linux; the os.Root confinement and
// component-level symlink checks remain active on every other platform.
const noFollowFlag = 0

// applyChildSubreaper is Linux-only.
func applyChildSubreaper() error { return nil }

// killTaskProcesses is Linux-only; other platforms keep the context-cancel
// based pause/delete behaviour.
func killTaskProcesses(taskID, dataDir string) {}

func (e *Engine) killTaskProcesses(taskID string) {}
