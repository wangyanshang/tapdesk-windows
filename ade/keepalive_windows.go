//go:build windows

package ade

import (
	"errors"
	"runtime"
	"sync"
	"syscall"
)

var (
	modKernel32ADE              = syscall.NewLazyDLL("kernel32.dll")
	procSetThreadExecutionState = modKernel32ADE.NewProc("SetThreadExecutionState")
)

const (
	esContinuous     uintptr = 0x80000000
	esSystemRequired uintptr = 0x00000001
)

type keepaliveCmd struct {
	active bool
	close  bool
	reply  chan error
}

// win32KeepaliveBackend invokes SetThreadExecutionState on a dedicated OS-thread-locked goroutine
// because ES_CONTINUOUS state is strictly bound to the calling Win32 thread.
type win32KeepaliveBackend struct {
	mu     sync.Mutex
	cmdCh  chan keepaliveCmd
	closed bool
}

func newPlatformKeepaliveBackend() KeepaliveBackend {
	b := &win32KeepaliveBackend{
		cmdCh: make(chan keepaliveCmd),
	}
	go b.loop()
	return b
}

func (b *win32KeepaliveBackend) loop() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	for cmd := range b.cmdCh {
		if cmd.close {
			_, _, _ = procSetThreadExecutionState.Call(esContinuous)
			cmd.reply <- nil
			return
		}
		flags := esContinuous
		if cmd.active {
			flags |= esSystemRequired
		}
		r, _, err := procSetThreadExecutionState.Call(flags)
		if r == 0 {
			if err == nil || errors.Is(err, syscall.Errno(0)) {
				err = errors.New("SetThreadExecutionState failed")
			}
			cmd.reply <- err
		} else {
			cmd.reply <- nil
		}
	}
}

func (b *win32KeepaliveBackend) SetActive(active bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return errors.New("keepalive backend closed")
	}
	reply := make(chan error, 1)
	b.cmdCh <- keepaliveCmd{active: active, reply: reply}
	return <-reply
}

func (b *win32KeepaliveBackend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	b.closed = true
	reply := make(chan error, 1)
	b.cmdCh <- keepaliveCmd{close: true, reply: reply}
	err := <-reply
	close(b.cmdCh)
	return err
}
