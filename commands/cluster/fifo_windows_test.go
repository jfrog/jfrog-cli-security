//go:build windows

package cluster

import "errors"

func makeFifo(string) error { return errors.New("fifo not supported on windows") }
