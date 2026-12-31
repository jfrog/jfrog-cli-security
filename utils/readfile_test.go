package utils

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// makeFifo creates a named pipe with mkfifo; the test is skipped where that is not available (Windows).
func makeFifo(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fifo not supported on windows")
	}
	if out, err := exec.Command("mkfifo", path).CombinedOutput(); err != nil {
		t.Skipf("mkfifo not available: %v %s", err, out)
	}
}

func TestReadRegularFileRejectsFifo(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "f")
	makeFifo(t, fifo)
	done := make(chan error, 1)
	go func() { _, err := ReadRegularFile(fifo, 1024); done <- err }()
	select {
	case err := <-done:
		assert.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("ReadRegularFile blocked on a FIFO")
	}
}

// The open itself must not wait for a writer: a FIFO that replaces the file after the Lstat is opened at once and
// then rejected as not regular.
func TestOpenWithoutBlockingReturnsAtOnceOnAFifo(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "f")
	makeFifo(t, fifo)
	type opened struct {
		f   *os.File
		err error
	}
	done := make(chan opened, 1)
	go func() { f, err := OpenWithoutBlocking(fifo); done <- opened{f, err} }()
	select {
	case o := <-done:
		require.NoError(t, o.err)
		defer func() { _ = o.f.Close() }()
		info, err := o.f.Stat()
		require.NoError(t, err)
		assert.False(t, info.Mode().IsRegular())
	case <-time.After(5 * time.Second):
		t.Fatal("the open blocked on a FIFO")
	}
}

// A symlink at the path (for example swapped in by the scanner output dir owner) is never read: Lstat rejects it, and
// the post-open SameFile check covers a swap between the Lstat and the open.
func TestReadRegularFileRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real")
	require.NoError(t, os.WriteFile(target, []byte("x"), 0o600))
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks not supported: %v", err)
	}
	_, err := ReadRegularFile(link, 1024)
	assert.Error(t, err)
}
