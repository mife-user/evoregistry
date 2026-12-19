//go:build unix

package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

var (
	lockedPathsMu sync.Mutex
	lockedPaths   = make(map[string]struct{})
)

type fileLock struct {
	absPath string
	file    *os.File
	once    sync.Once
}

// syncDir 对父目录执行 POSIX fsync，确保 rename/create 元数据持久化到磁盘。
// 仅忽略个别文件系统不支持目录 fsync 的 EINVAL/EROFS。
func syncDir(dir string) error {
	df, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := df.Sync()
	closeErr := df.Close()
	if syncErr != nil {
		if errors.Is(syncErr, syscall.EINVAL) || errors.Is(syncErr, syscall.EROFS) {
			return closeErr
		}
		return syncErr
	}
	return closeErr
}

// acquireFileLock 获取跨进程及同进程排他文件锁（非阻塞 Fail-Closed）。
func acquireFileLock(path string) (*fileLock, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	lockedPathsMu.Lock()
	if _, exists := lockedPaths[abs]; exists {
		lockedPathsMu.Unlock()
		return nil, fmt.Errorf("store lock already held by this process: %s", abs)
	}
	lockedPaths[abs] = struct{}{}
	lockedPathsMu.Unlock()

	cleanupMap := func() {
		lockedPathsMu.Lock()
		delete(lockedPaths, abs)
		lockedPathsMu.Unlock()
	}

	f, err := os.OpenFile(abs, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		cleanupMap()
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		cleanupMap()
		return nil, fmt.Errorf("acquire store lock %s: %w", abs, err)
	}
	return &fileLock{absPath: abs, file: f}, nil
}

func (l *fileLock) Release() error {
	if l == nil {
		return nil
	}
	var retErr error
	l.once.Do(func() {
		if l.file != nil {
			uErr := syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
			cErr := l.file.Close()
			if uErr != nil {
				retErr = uErr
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
