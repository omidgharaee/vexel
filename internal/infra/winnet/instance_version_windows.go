//go:build windows

package winnet

import (
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/mod/semver"
	"golang.org/x/sys/windows"

	"tunnelrouter/internal/domain"
)

var procFindInstanceWindow = modUser32Instance.NewProc("FindWindowW")

func newerInstanceVersion(incoming, running string) bool {
	incoming = domain.NormalizeSemver(incoming)
	running = domain.NormalizeSemver(running)
	// x/mod also accepts shorthand such as v1. Reject partial metadata
	// before asking a working instance to shut down.
	valid := func(v string) bool {
		return strings.Count(v, ".") >= 2 && semver.IsValid("v"+v)
	}
	return valid(incoming) && valid(running) && domain.CompareSemver(incoming, running) > 0
}

// Look up the GUI on this desktop, including hidden tray windows. The service
// and other copies of the executable on disk are not the running GUI.
func runningInstanceVersion() string {
	title, _ := windows.UTF16PtrFromString("Vexel")
	for _, class := range []string{"webview", "VexelTrayFallbackWindow"} {
		name, _ := windows.UTF16PtrFromString(class)
		hwnd, _, _ := procFindInstanceWindow.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(title)))
		if hwnd == 0 {
			continue
		}
		var pid uint32
		if _, err := windows.GetWindowThreadProcessId(windows.HWND(hwnd), &pid); err != nil {
			continue
		}
		if version := vexelFileVersion(queryProcessImagePath(pid)); version != "" {
			return version
		}
	}
	return ""
}

func vexelFileVersion(path string) string {
	if path == "" {
		return ""
	}
	size, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil || size == 0 || size > 1<<20 {
		return ""
	}
	data := make([]byte, size)
	block := unsafe.Pointer(&data[0])
	if windows.GetFileVersionInfo(path, 0, size, block) != nil {
		return ""
	}
	defer runtime.KeepAlive(data)
	value := func(key string) string {
		var p *uint16
		var n uint32
		if windows.VerQueryValue(block, `\StringFileInfo\040904B0\`+key, unsafe.Pointer(&p), &n) != nil || p == nil || n == 0 {
			return ""
		}
		return windows.UTF16ToString(unsafe.Slice(p, n))
	}
	if value("ProductName") != "Vexel" || value("OriginalFilename") != "Vexel.exe" {
		return ""
	}
	if version := value("AppVersion"); version != "" {
		return version
	}
	// Releases through v1.0.4 only have the four-part Windows version.
	version := value("ProductVersion")
	if strings.Count(version, ".") == 3 {
		return strings.TrimSuffix(version, ".0")
	}
	return version
}
