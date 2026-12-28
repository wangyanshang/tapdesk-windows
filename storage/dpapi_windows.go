//go:build windows

package storage

import (
	"errors"
	"syscall"
	"unsafe"
)

var (
	modCrypt32          = syscall.NewLazyDLL("crypt32.dll")
	procCryptProtect    = modCrypt32.NewProc("CryptProtectData")
	procCryptUnprotect  = modCrypt32.NewProc("CryptUnprotectData")
	modKernel32Storage  = syscall.NewLazyDLL("kernel32.dll")
	procLocalFree       = modKernel32Storage.NewProc("LocalFree")
)

const cryptprotectUIForbidden = 0x1

type dataBlob struct {
	cbData uint32
	pbData *byte
}

// DPAPIProtector encrypts state blobs using Windows Current-User DPAPI (crypt32.dll).
type DPAPIProtector struct {
	Entropy []byte
}

// NewPlatformProtector returns the Windows DPAPI protector bound to this app's entropy.
func NewPlatformProtector() Protector {
	return &DPAPIProtector{
		Entropy: []byte("MacTapWindows-DPAPI-v1"),
	}
}

func (p *DPAPIProtector) Protect(plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, errors.New("dpapi: empty plaintext")
	}
	inBlob := dataBlob{
		cbData: uint32(len(plaintext)),
		pbData: &plaintext[0],
	}
	var entropyPtr uintptr
	var entropyBlob dataBlob
	if len(p.Entropy) > 0 {
		entropyBlob = dataBlob{
			cbData: uint32(len(p.Entropy)),
			pbData: &p.Entropy[0],
		}
		entropyPtr = uintptr(unsafe.Pointer(&entropyBlob))
	}
	var outBlob dataBlob
	r1, _, err := procCryptProtect.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		0,
		entropyPtr,
		0,
		0,
		uintptr(cryptprotectUIForbidden),
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r1 == 0 {
		return nil, err
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(outBlob.pbData)))

	out := make([]byte, outBlob.cbData)
	copy(out, unsafe.Slice(outBlob.pbData, outBlob.cbData))
	return out, nil
}

func (p *DPAPIProtector) Unprotect(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, errors.New("dpapi: empty ciphertext")
	}
	inBlob := dataBlob{
		cbData: uint32(len(ciphertext)),
		pbData: &ciphertext[0],
	}
	var entropyPtr uintptr
	var entropyBlob dataBlob
	if len(p.Entropy) > 0 {
		entropyBlob = dataBlob{
			cbData: uint32(len(p.Entropy)),
			pbData: &p.Entropy[0],
		}
		entropyPtr = uintptr(unsafe.Pointer(&entropyBlob))
	}
	var outBlob dataBlob
	r1, _, err := procCryptUnprotect.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		0,
		entropyPtr,
		0,
		0,
		uintptr(cryptprotectUIForbidden),
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r1 == 0 {
		return nil, err
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(outBlob.pbData)))

	out := make([]byte, outBlob.cbData)
	copy(out, unsafe.Slice(outBlob.pbData, outBlob.cbData))
	return out, nil
}
