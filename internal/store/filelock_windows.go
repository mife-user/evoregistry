//go:build windows

package store

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

var (
	kernel32DLL      = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = kernel32DLL.NewProc("LockFileEx")
	procUnlockFileEx = kernel32DLL.NewProc("UnlockFileEx")

	lockedPathsMu sync.Mutex
	lockedPaths   = make(map[string]struct{})
)

const (
	lockfileFailImmediately = 0x00000001
	lockfileExclusiveLock   = 0x00000002
)

type fileLock struct {
	absPath string
	file    *os.File
	once    sync.Once
}

// syncDir 在 Windows 平台安全返回 nil（Windows 不支持对目录句柄调用 FlushFileBuffers）。
func syncDir(_ string) error {
	return nil
}

func normalizeLockPath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(abs)
	if resolved, rErr := filepath.EvalSymlinks(dir); rErr == nil {
		abs = filepath.Join(resolved, filepath.Base(abs))
	}
	return strings.ToLower(abs), nil
}

// acquireFileLock 使用 LockFileEx 与进程内路径互斥表获取排他锁（非阻塞 Fail-Closed）。
func acquireFileLock(path string) (*fileLock, error) {
	rawAbs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	normKey, err := normalizeLockPath(path)
	if err != nil {
		return nil, err
	}
	lockedPathsMu.Lock()
	if _, exists := lockedPaths[normKey]; exists {
		lockedPathsMu.Unlock()
		return nil, fmt.Errorf("store lock already held by this process: %s", rawAbs)
	}
	lockedPaths[normKey] = struct{}{}
	lockedPathsMu.Unlock()

	cleanupMap := func() {
		lockedPathsMu.Lock()
		delete(lockedPaths, normKey)
		lockedPathsMu.Unlock()
	}

	if err := procLockFileEx.Find(); err != nil {
		cleanupMap()
		return nil, fmt.Errorf("resolve LockFileEx: %w", err)
	}
	if err := procUnlockFileEx.Find(); err != nil {
		cleanupMap()
		return nil, fmt.Errorf("resolve UnlockFileEx: %w", err)
	}

	f, err := os.OpenFile(rawAbs, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		cleanupMap()
		return nil, err
	}
	if fi, sErr := f.Stat(); sErr != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		cleanupMap()
		if sErr != nil {
			return nil, sErr
		}
		return nil, fmt.Errorf("store lock path is not a regular file: %s", rawAbs)
	}
	var ol syscall.Overlapped
	r1, _, callErr := syscall.Syscall6(
		procLockFileEx.Addr(),
		6,
		f.Fd(),
		uintptr(lockfileExclusiveLock|lockfileFailImmediately),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ol)),
	)
	runtime.KeepAlive(f)
	runtime.KeepAlive(&ol)
	if r1 == 0 {
		_ = f.Close()
		cleanupMap()
		return nil, fmt.Errorf("acquire store lock %s: %w", rawAbs, callErr)
	}
	return &fileLock{absPath: normKey, file: f}, nil
}

func (l *fileLock) Release() error {
	if l == nil {
		return nil
	}
	var retErr error
	l.once.Do(func() {
		if l.file != nil {
			var ol syscall.Overlapped
			r1, _, callErr := syscall.Syscall6(
				procUnlockFileEx.Addr(),
				5,
				l.file.Fd(),
				0,
				1,
				0,
				uintptr(unsafe.Pointer(&ol)),
				0,
			)
			runtime.KeepAlive(l.file)
			runtime.KeepAlive(&ol)
			cErr := l.file.Close()
			if r1 == 0 {
				retErr = callErr
			} else if cErr != nil {
				retErr = cErr
			}
			l.file = nil
		}
		lockedPathsMu.Lock()
		delete(lockedPaths, l.absPath)
		lockedPathsMu.Unlock()
	})
	return retErr
}
