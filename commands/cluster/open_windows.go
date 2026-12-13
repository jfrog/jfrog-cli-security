//go:build windows

package cluster

import "os"

// openNoFollow is a plain open on Windows; the post-open regular-file and SameFile checks guard the swap.
func openNoFollow(path string) (*os.File, error) { return os.Open(path) }
