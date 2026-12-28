//go:build !windows

package ui

import "sync"

// HeadlessController is a non-Windows stub UI controller for CLI/testing.
type HeadlessController struct {
	mu     sync.Mutex
	stopCh chan struct{}
	closed bool
}

func NewPlatformController(_ Callbacks, _ bool) Controller {
	return &HeadlessController{stopCh: make(chan struct{})}
}

func (h *HeadlessController) Run() error {
	<-h.stopCh
	return nil
}

func (h *HeadlessController) NotifyUpdate() {}

func (h *HeadlessController) Close() {
	h.mu.Lock()
	if !h.closed {
		h.closed = true
		close(h.stopCh)
	}
	h.mu.Unlock()
}
