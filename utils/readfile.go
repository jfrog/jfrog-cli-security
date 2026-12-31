package utils

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// ReadRegularFile reads a regular, non-symlink file of at most limit bytes. Lstat rejects symlinks, FIFOs and other
// special files before the open, so the read can neither follow a link nor block on a pipe.
func ReadRegularFile(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds the size limit", filepath.Base(path))
	}
	return data, nil
}
