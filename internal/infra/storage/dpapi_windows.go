//go:build windows

package storage

import (
	"encoding/base64"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const dpapiPrefix = "dpapi:v1:"

var (
	modCrypt32              = windows.NewLazySystemDLL("crypt32.dll")
	procCryptProtectData    = modCrypt32.NewProc("CryptProtectData")
	procCryptUnprotectData  = modCrypt32.NewProc("CryptUnprotectData")
	dpapiEntropyBytes       = []byte("Vexel-DPAPI-Config-v1")
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func makeBlob(b []byte) dataBlob {
	if len(b) == 0 {
		return dataBlob{}
	}
	return dataBlob{
		cbData: uint32(len(b)),
		pbData: &b[0],
	}
}

// encryptSecret protects sensitive configuration strings at rest using Windows DPAPI
// scoped to the current Windows user account (CRYPTPROTECT_UI_FORBIDDEN).
func encryptSecret(plain string) string {
	if plain == "" || strings.HasPrefix(plain, dpapiPrefix) {
		return plain
	}
	inBytes := []byte(plain)
	inBlob := makeBlob(inBytes)
	entropy := makeBlob(dpapiEntropyBytes)
	var outBlob dataBlob

	const cryptProtectUIForbidden = 0x1
	r, _, _ := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		0,
		uintptr(unsafe.Pointer(&entropy)),
		0,
		0,
		cryptProtectUIForbidden,
		uintptr(unsafe.Pointer(&outBlob)),
	)
	runtime.KeepAlive(inBytes)
	runtime.KeepAlive(dpapiEntropyBytes)
	if r == 0 || outBlob.pbData == nil || outBlob.cbData == 0 {
		return plain
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.pbData)))

	cipherBytes := unsafe.Slice(outBlob.pbData, outBlob.cbData)
	return dpapiPrefix + base64.StdEncoding.EncodeToString(cipherBytes)
}

// decryptSecret unprotects a DPAPI-encrypted configuration string; plaintext values
// from older versions or manual edits pass through unchanged.
func decryptSecret(val string) string {
	if !strings.HasPrefix(val, dpapiPrefix) {
		return val
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(val, dpapiPrefix))
	if err != nil || len(raw) == 0 {
		return val
	}
	inBlob := makeBlob(raw)
	entropy := makeBlob(dpapiEntropyBytes)
	var outBlob dataBlob

	const cryptProtectUIForbidden = 0x1
	r, _, _ := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		0,
		uintptr(unsafe.Pointer(&entropy)),
		0,
		0,
		cryptProtectUIForbidden,
		uintptr(unsafe.Pointer(&outBlob)),
	)
	runtime.KeepAlive(raw)
	runtime.KeepAlive(dpapiEntropyBytes)
	if r == 0 || outBlob.pbData == nil {
		return val
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.pbData)))

	plainBytes := make([]byte, outBlob.cbData)
	copy(plainBytes, unsafe.Slice(outBlob.pbData, outBlob.cbData))
	return string(plainBytes)
}
