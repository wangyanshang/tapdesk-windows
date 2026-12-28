//go:build !windows

package ade

import "sync"

type stubKeepaliveBackend struct {
	mu     sync.Mutex
	active bool
}

func newPlatformKeepaliveBackend() KeepaliveBackend {
	return &stubKeepaliveBackend{}
}

func (b *stubKeepaliveBackend) SetActive(active bool) error {
	b.mu.Lock()
	b.active = active
	b.mu.Unlock()
	return nil
}

func (b *stubKeepaliveBackend) Close() error {
	b.mu.Lock()
	b.active = false
	b.mu.Unlock()
	return nil
}
