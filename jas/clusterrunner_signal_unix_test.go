//go:build !windows

package jas

import (
	"os"
	"os/signal"
	"time"
)

func waitForInterrupt(markerBase string) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt)
	_ = os.WriteFile(markerBase+".started", nil, 0o600)
	select {
	case <-ch:
	case <-time.After(20 * time.Second):
	}
}

func ignoreInterruptAndSleep(markerBase string) {
	signal.Ignore(os.Interrupt)
	_ = os.WriteFile(markerBase+".started", nil, 0o600)
	time.Sleep(30 * time.Second)
}
