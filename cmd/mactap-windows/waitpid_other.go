//go:build !windows

package main

import "time"

func waitForParentProcess(_ int, _ time.Duration) {}
