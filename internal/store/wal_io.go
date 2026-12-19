package store

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
)

const (
	maxWALFrameBytes     = 32 << 20  // 32 MiB 单帧上限（防 OOM 同时解除 4 MiB Scanner 死锁）
	maxSnapshotFileBytes = 128 << 20 // 128 MiB 快照上限
)

var errWALLineTooLong = errors.New("wal frame exceeds maximum allowed size")

// readLineBounded 流式读取以 '\n' 结尾的一行，严格限制最大字节数避免无界 OOM。
// 返回值为 (lineBytes, isEOF, err)；遇到 EOF 时返回 (剩余字节, true, nil)。
// 注意：返回 errWALLineTooLong 后 bufio.Reader 的流位置不确定，调用方应立即关闭文件。
func readLineBounded(r *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	var out []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(frag) > 0 {
			if len(frag) > maxBytes-len(out) {
				return nil, false, fmt.Errorf("%w (%d bytes)", errWALLineTooLong, maxBytes)
			}
			out = append(out, frag...)
		}
		if err == nil {
			return out, false, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			return out, true, nil
		}
		return nil, false, err
	}
}

// isOnlyWhitespaceRemaining 恒定内存流式检查剩余字节是否全部为空白符，替代无界 io.ReadAll。
func isOnlyWhitespaceRemaining(r io.Reader) (bool, error) {
	var buf [32 * 1024]byte
	for {
		n, err := r.Read(buf[:])
		if n > 0 && len(bytes.TrimSpace(buf[:n])) > 0 {
			return false, nil
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return true, nil
			}
			return false, err
		}
	}
}
