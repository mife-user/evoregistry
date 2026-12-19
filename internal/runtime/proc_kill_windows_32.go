//go:build windows && (386 || arm)

package runtime

// jobObjectBasicLimitInformation 按 Win32 32-bit ABI 对齐（总长 48 字节，末尾显式补 4 字节对齐填充）。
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
	_                       uint32
}
