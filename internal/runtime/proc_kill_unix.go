//go:build unix

package runtime

import (
	"context"
	"os/exec"
	"syscall"
)

// runCmdWithProcessTree 在独立进程组中启动子进程，取消或退出时级联强杀整个进程树。
func runCmdWithProcessTree(ctx context.Context, cmd *exec.Cmd) error {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	} else {
		cmd.SysProcAttr.Setpgid = true
	}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	err := cmd.Start()
	if err != nil {
		return err
	}
	// 正常退出后也尽力清理残余孙进程组（忽略 ESRCH）
	waitErr := cmd.Wait()
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	if ctx.Err() != nil && waitErr != nil {
		return waitErr
	}
	return waitErr
}
