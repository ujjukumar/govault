//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows Hello keeps the vault's user key wrapped by a key the TPM holds
// and releases only after the user's gesture. The wrapped key is public: it
// lives in a file, and copying it to another machine or account is useless
// without the TPM key it was made with.
const (
	helloProviderName = "Microsoft Platform Crypto Provider"
	helloKeyPrefix    = "govault-hello-"
	helloKeyBits      = 2048

	helloUIPolicyProperty = "UI Policy"
	helloLengthProperty   = "Length"
	helloImplTypeProperty = "Impl Type"

	helloUIPolicyVersion = 1
	helloUIProtectKey    = 0x00000001
	helloUIHighProtect   = 0x00000002
	helloOverwriteKey    = 0x00000080
	helloImplHardware    = 0x00000001
	helloPadOAEP         = 0x00000004
)

// SECURITY_STATUS values Windows Hello reports through CNG.
const (
	nteNoKey             = 0x8009000D
	ntePerm              = 0x80090010
	nteNotFound          = 0x80090011
	nteBadKeyset         = 0x80090016
	nteBadKeysetParam    = 0x8009001F
	nteInvalidParameter  = 0x80090027
	nteBufferTooSmall    = 0x80090028
	nteNotSupported      = 0x80090029
	nteDeviceNotReady    = 0x80090030
	nteAuthenticationIgn = 0x80090031
	nteUserCancelled     = 0x80090036
)

var (
	ncryptDLL = windows.NewLazySystemDLL("ncrypt.dll")

	procNCryptOpenStorageProvider = ncryptDLL.NewProc("NCryptOpenStorageProvider")
	procNCryptCreatePersistedKey  = ncryptDLL.NewProc("NCryptCreatePersistedKey")
	procNCryptOpenKey             = ncryptDLL.NewProc("NCryptOpenKey")
	procNCryptSetProperty         = ncryptDLL.NewProc("NCryptSetProperty")
	procNCryptGetProperty         = ncryptDLL.NewProc("NCryptGetProperty")
	procNCryptFinalizeKey         = ncryptDLL.NewProc("NCryptFinalizeKey")
	procNCryptEncrypt             = ncryptDLL.NewProc("NCryptEncrypt")
	procNCryptDecrypt             = ncryptDLL.NewProc("NCryptDecrypt")
	procNCryptDeleteKey           = ncryptDLL.NewProc("NCryptDeleteKey")
	procNCryptFreeObject          = ncryptDLL.NewProc("NCryptFreeObject")
)

// nCryptUIPolicy is NCRYPT_UI_POLICY from ncrypt.h. The strings keep their
// pointers alive for the length of the SetProperty call.
type nCryptUIPolicy struct {
	Version       uint32
	Flags         uint32
	CreationTitle *uint16
	FriendlyName  *uint16
	Description   *uint16
}

type windowsHello struct{}

func newHardwareKeychain() hardwareKeychain { return windowsHello{} }

// Available reports whether the platform key store is backed by a TPM. When
// it is not, the app leaves Hello off and the GoVault PIN remains the quick
// unlock.
func (windowsHello) Available() bool {
	provider, err := helloProvider()
	if err != nil {
		return false
	}
	defer procNCryptFreeObject.Call(provider)

	prop, err := windows.UTF16PtrFromString(helloImplTypeProperty)
	if err != nil {
		return false
	}
	var impl, size uint32
	status, _, _ := procNCryptGetProperty.Call(provider, uintptr(unsafe.Pointer(prop)),
		uintptr(unsafe.Pointer(&impl)), 4, uintptr(unsafe.Pointer(&size)), 0)
	return int32(status) >= 0 && impl&helloImplHardware != 0
}

func (windowsHello) Add(account string, secret []byte) error {
	if len(secret) == 0 {
		return errParam
	}
	dir, err := helloDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	provider, err := helloProvider()
	if err != nil {
		return err
	}
	defer procNCryptFreeObject.Call(provider)

	key, err := helloKey(provider, helloName(account), true)
	if err != nil {
		return err
	}
	defer procNCryptFreeObject.Call(key)

	wrapped, err := helloEncrypt(key, secret)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, helloName(account)+".bin")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, wrapped, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (windowsHello) Copy(account, _ string) ([]byte, error) {
	dir, err := helloDir()
	if err != nil {
		return nil, err
	}
	wrapped, err := os.ReadFile(filepath.Join(dir, helloName(account)+".bin"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, errItemNotFound
	}
	if err != nil {
		return nil, err
	}
	provider, err := helloProvider()
	if err != nil {
		return nil, err
	}
	defer procNCryptFreeObject.Call(provider)

	key, err := helloKey(provider, helloName(account), false)
	if err != nil {
		return nil, err
	}
	defer procNCryptFreeObject.Call(key)

	out := make([]byte, len(wrapped))
	var needed uint32
	status, _, _ := procNCryptDecrypt.Call(key, uintptr(unsafe.Pointer(&wrapped[0])),
		uintptr(len(wrapped)), 0, uintptr(unsafe.Pointer(&out[0])), uintptr(len(out)),
		uintptr(unsafe.Pointer(&needed)), helloPadOAEP)
	if int32(status) < 0 {
		return nil, helloStatus("decrypt", int32(status))
	}
	return out[:needed], nil
}

func (windowsHello) Exists(account string) (bool, error) {
	dir, err := helloDir()
	if err != nil {
		return false, err
	}
	if _, err := os.Stat(filepath.Join(dir, helloName(account)+".bin")); err != nil {
		return false, nil
	}
	provider, err := helloProvider()
	if err != nil {
		return false, err
	}
	defer procNCryptFreeObject.Call(provider)

	key, err := helloKey(provider, helloName(account), false)
	if err != nil {
		if errors.Is(err, errItemNotFound) {
			return false, nil
		}
		return false, err
	}
	procNCryptFreeObject.Call(key)
	return true, nil
}

func (windowsHello) Delete(account string) error {
	var firstErr error
	if provider, err := helloProvider(); err == nil {
		key, kerr := helloKey(provider, helloName(account), false)
		if kerr == nil {
			status, _, _ := procNCryptDeleteKey.Call(key, 0)
			if int32(status) < 0 && !helloMissing(int32(status)) {
				firstErr = helloStatus("delete key", int32(status))
			}
		} else if !errors.Is(kerr, errItemNotFound) {
			firstErr = kerr
		}
		procNCryptFreeObject.Call(provider)
	}
	if dir, err := helloDir(); err == nil {
		if rerr := os.Remove(filepath.Join(dir, helloName(account)+".bin")); rerr != nil && !errors.Is(rerr, os.ErrNotExist) && firstErr == nil {
			firstErr = rerr
		}
	}
	return firstErr
}

// helloProvider opens the TPM-backed platform provider. It fails on machines
// without one, which is how the app tells Hello is not usable.
func helloProvider() (uintptr, error) {
	name, err := windows.UTF16PtrFromString(helloProviderName)
	if err != nil {
		return 0, err
	}
	var provider uintptr
	status, _, _ := procNCryptOpenStorageProvider.Call(uintptr(unsafe.Pointer(&provider)),
		uintptr(unsafe.Pointer(name)), 0)
	if int32(status) < 0 {
		return 0, helloStatus("open provider", int32(status))
	}
	return provider, nil
}

// helloKey opens the persisted key for account, creating it with the Hello UI
// policy when it is missing and create is set.
func helloKey(provider uintptr, name string, create bool) (uintptr, error) {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	var key uintptr
	status, _, _ := procNCryptOpenKey.Call(provider, uintptr(unsafe.Pointer(&key)),
		uintptr(unsafe.Pointer(namePtr)), 0, 0)
	if int32(status) >= 0 {
		return key, nil
	}
	if !create || !helloMissing(int32(status)) {
		return 0, helloStatus("open key", int32(status))
	}

	alg, err := windows.UTF16PtrFromString("RSA")
	if err != nil {
		return 0, err
	}
	status, _, _ = procNCryptCreatePersistedKey.Call(provider, uintptr(unsafe.Pointer(&key)),
		uintptr(unsafe.Pointer(alg)), uintptr(unsafe.Pointer(namePtr)), 0, helloOverwriteKey)
	if int32(status) < 0 {
		return 0, helloStatus("create key", int32(status))
	}

	lengthProp, err := windows.UTF16PtrFromString(helloLengthProperty)
	if err != nil {
		procNCryptFreeObject.Call(key)
		return 0, err
	}
	bits := uint32(helloKeyBits)
	status, _, _ = procNCryptSetProperty.Call(key, uintptr(unsafe.Pointer(lengthProp)),
		uintptr(unsafe.Pointer(&bits)), 4, 0)
	if int32(status) < 0 {
		procNCryptFreeObject.Call(key)
		return 0, helloStatus("set length", int32(status))
	}

	title, err := windows.UTF16PtrFromString("GoVault")
	if err != nil {
		procNCryptFreeObject.Call(key)
		return 0, err
	}
	policy := nCryptUIPolicy{
		Version:       helloUIPolicyVersion,
		Flags:         helloUIProtectKey | helloUIHighProtect,
		CreationTitle: title,
		FriendlyName:  title,
	}
	policyProp, err := windows.UTF16PtrFromString(helloUIPolicyProperty)
	if err != nil {
		procNCryptFreeObject.Call(key)
		return 0, err
	}
	status, _, _ = procNCryptSetProperty.Call(key, uintptr(unsafe.Pointer(policyProp)),
		uintptr(unsafe.Pointer(&policy)), unsafe.Sizeof(policy), 0)
	if int32(status) < 0 {
		procNCryptFreeObject.Call(key)
		return 0, helloStatus("set UI policy", int32(status))
	}

	status, _, _ = procNCryptFinalizeKey.Call(key, 0)
	if int32(status) < 0 {
		procNCryptFreeObject.Call(key)
		return 0, helloStatus("finalize key", int32(status))
	}
	return key, nil
}

func helloEncrypt(key uintptr, plain []byte) ([]byte, error) {
	var needed uint32
	status, _, _ := procNCryptEncrypt.Call(key, uintptr(unsafe.Pointer(&plain[0])),
		uintptr(len(plain)), 0, 0, 0, uintptr(unsafe.Pointer(&needed)), helloPadOAEP)
	if s := int32(status); s < 0 && uint32(s) != nteBufferTooSmall {
		return nil, helloStatus("encrypt size", s)
	}
	out := make([]byte, needed)
	status, _, _ = procNCryptEncrypt.Call(key, uintptr(unsafe.Pointer(&plain[0])),
		uintptr(len(plain)), 0, uintptr(unsafe.Pointer(&out[0])), uintptr(len(out)),
		uintptr(unsafe.Pointer(&needed)), helloPadOAEP)
	if int32(status) < 0 {
		return nil, helloStatus("encrypt", int32(status))
	}
	return out[:needed], nil
}

// helloName derives a stable, filesystem-safe name from the account, so no
// account ID reaches the key store or the file name.
func helloName(account string) string {
	sum := sha256.Sum256([]byte(account))
	return helloKeyPrefix + hex.EncodeToString(sum[:16])
}

func helloDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "GoVault", "hello"), nil
}

func helloMissing(status int32) bool {
	switch uint32(status) {
	case nteNoKey, nteNotFound, nteBadKeyset:
		return true
	}
	return false
}

// helloStatus turns a CNG failure into the keychain errors the app already
// understands, so cancels, missing keys and a missing TPM behave the same as
// on macOS.
func helloStatus(op string, status int32) error {
	switch uint32(status) {
	case nteUserCancelled:
		return errUserCanceled
	case nteAuthenticationIgn, ntePerm:
		return errAuthFailed
	case nteNoKey, nteNotFound, nteBadKeyset:
		return errItemNotFound
	case nteDeviceNotReady, nteNotSupported, nteBadKeysetParam:
		return errNotAvailable
	case nteInvalidParameter:
		return errParam
	}
	return fmt.Errorf("windows hello: %s: 0x%08X", op, uint32(status))
}
