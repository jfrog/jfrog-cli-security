package utils

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// ReadRegularFile reads a regular, non-symlink file of at most limit bytes. Lstat rejects symlinks and FIFOs before
// the open (so the open cannot block on a FIFO), then the opened handle is verified to be the regular file Lstat saw
// (os.SameFile), so a swap of the path between the check and the open cannot redirect the read.
func ReadRegularFile(path string, limit int64) ([]byte, error) {
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	f, err := OpenWithoutBlocking(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	finfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds the size limit", filepath.Base(path))
	}
	return data, nil
}

// OpenWithoutBlocking opens path for reading. O_NONBLOCK makes the open of a FIFO that was swapped in after an Lstat
// return at once instead of waiting for a writer, so the checks that follow can reject it. It has no effect on a regular file.
func OpenWithoutBlocking(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
