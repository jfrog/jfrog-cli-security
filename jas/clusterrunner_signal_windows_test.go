//go:build windows

package jas

import "time"

func waitForInterrupt(string)        { time.Sleep(time.Second) }
func ignoreInterruptAndSleep(string) { time.Sleep(time.Second) }
