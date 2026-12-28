package jas

import (
	"os"
	"os/signal"
	"runtime"
	"time"
)

// waitForInterrupt is the stub scanner that stops on an interrupt. On Windows a child cannot be interrupted gracefully
// (the interrupt tests are skipped there), so it just sleeps briefly.
func waitForInterrupt(markerBase string) {
	if runtime.GOOS == "windows" {
		time.Sleep(time.Second)
		return
	}
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt)
	_ = os.WriteFile(markerBase+".started", nil, 0o600) // #nosec G703 -- test helper, temp paths only
	select {
	case <-ch:
	case <-time.After(20 * time.Second):
	}
}

// ignoreInterruptAndSleep is the stub scanner that ignores an interrupt, so the runner has to kill it.
func ignoreInterruptAndSleep(markerBase string) {
	if runtime.GOOS == "windows" {
		time.Sleep(time.Second)
		return
	}
	signal.Ignore(os.Interrupt)
	_ = os.WriteFile(markerBase+".started", nil, 0o600) // #nosec G703 -- test helper, temp paths only
	time.Sleep(30 * time.Second)
}
