//go:build windows

package runtime

import (
	"context"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"
)

const (
	jobObjectExtendedLimitInformation = 9
	jobObjectLimitKillOnJobClose      = 0x00002000
	processSetQuota                   = 0x0100
	processTerminate                  = 0x0001
)

type jobObjectBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type jobObjectIOCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectExtendedLimitInformationStruct struct {
	BasicLimitInformation jobObjectBasicLimitInformation
	IoInfo                jobObjectIOCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

var (
	modKernel32              = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW     = modKernel32.NewProc("CreateJobObjectW")
	procSetInfoJobObject     = modKernel32.NewProc("SetInformationJobObject")
	procAssignProcToJobObj   = modKernel32.NewProc("AssignProcessToJobObject")
	procTerminateJobObject   = modKernel32.NewProc("TerminateJobObject")
)

func createKillOnCloseJob() (syscall.Handle, error) {
	h, _, err := procCreateJobObjectW.Call(0, 0)
	if h == 0 {
		return 0, err
	}
	job := syscall.Handle(h)
	var info jobObjectExtendedLimitInformationStruct
	info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose
	r, _, setErr := procSetInfoJobObject.Call(
		uintptr(job),
		uintptr(jobObjectExtendedLimitInformation),
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)
	if r == 0 {
		_ = syscall.CloseHandle(job)
		return 0, setErr
	}
	return job, nil
}

// runCmdWithProcessTree 在 Windows 上使用 Job Object（KILL_ON_JOB_CLOSE）绑定子进程，
// 在超时取消或主进程退出时级联终止全部孙进程。
func runCmdWithProcessTree(ctx context.Context, cmd *exec.Cmd) error {
	if err := cmd.Start(); err != nil {
		return err
	}

	var job syscall.Handle
	if j, jErr := createKillOnCloseJob(); jErr == nil {
		if procH, oErr := syscall.OpenProcess(processSetQuota|processTerminate, false, uint32(cmd.Process.Pid)); oErr == nil {
			r, _, _ := procAssignProcToJobObj.Call(uintptr(j), uintptr(procH))
			_ = syscall.CloseHandle(procH)
			if r != 0 {
				job = j
			} else {
				_ = syscall.CloseHandle(j)
			}
		} else {
			_ = syscall.CloseHandle(j)
		}
	}

	done := make(chan struct{})
	var wg sync.WaitGroup
	if job != 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case <-ctx.Done():
				_, _, _ = procTerminateJobObject.Call(uintptr(job), 1)
			case <-done:
			}
		}()
	}

	waitErr := cmd.Wait()
	close(done)
	wg.Wait()
	if job != 0 {
		_, _, _ = procTerminateJobObject.Call(uintptr(job), 1)
		_ = syscall.CloseHandle(job)
	}
	return waitErr
}
