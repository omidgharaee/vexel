//go:build windows

package winnet

import (
	"fmt"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	ofnPathMustExist = 0x00000800
	ofnFileMustExist = 0x00001000
	ofnNoChangeDir   = 0x00000008
)

var (
	modComDlg32          = windows.NewLazySystemDLL("comdlg32.dll")
	procGetOpenFileNameW = modComDlg32.NewProc("GetOpenFileNameW")
)

// openFileNameW mirrors Windows OPENFILENAMEW (152 bytes on amd64).
type openFileNameW struct {
	StructSize      uint32
	_               uint32
	HWND            uintptr
	HInstance       uintptr
	Filter          *uint16
	CustomFilter    *uint16
	MaxCustomFilter uint32
	FilterIndex     uint32
	File            *uint16
	MaxFile         uint32
	_               uint32
	FileTitle       *uint16
	MaxFileTitle    uint32
	_               uint32
	InitialDir      *uint16
	Title           *uint16
	Flags           uint32
	FileOffset      uint16
	FileExtension   uint16
	DefExt          *uint16
	CustData        uintptr
	FnHook          uintptr
	TemplateName    *uint16
	PVReserved      uintptr
	DWReserved      uint32
	FlagsEx         uint32
}

// WindowsFilePicker implements ports.FilePicker via native Win32 GetOpenFileNameW.
type WindowsFilePicker struct{}

// NewWindowsFilePicker creates a WindowsFilePicker instance.
func NewWindowsFilePicker() *WindowsFilePicker {
	return &WindowsFilePicker{}
}

// PickExecutable opens a native Windows Open File Dialog filtered to .exe files.
// Returns ("", nil) if the user cancels the dialog.
func (p *WindowsFilePicker) PickExecutable() (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	fileBuf := make([]uint16, 1024)
	filter := utf16DoubleNull("Executable Files (*.exe)", "*.exe", "All Files (*.*)", "*.*")
	title, _ := windows.UTF16PtrFromString("انتخاب فایل اجرایی برنامه (.exe)")
	defExt, _ := windows.UTF16PtrFromString("exe")

	ofn := openFileNameW{
		StructSize:  uint32(unsafe.Sizeof(openFileNameW{})),
		Filter:      &filter[0],
		FilterIndex: 1,
		File:        &fileBuf[0],
		MaxFile:     uint32(len(fileBuf)),
		Title:       title,
		Flags:       ofnPathMustExist | ofnFileMustExist | ofnNoChangeDir,
		DefExt:      defExt,
	}

	ret, _, _ := procGetOpenFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
	if ret == 0 {
		// User cancelled or closed the dialog.
		return "", nil
	}

	selected := strings.TrimSpace(windows.UTF16ToString(fileBuf))
	if selected == "" {
		return "", fmt.Errorf("no file selected")
	}
	return selected, nil
}

func utf16DoubleNull(parts ...string) []uint16 {
	var out []uint16
	for _, s := range parts {
		u16, err := windows.UTF16FromString(s)
		if err != nil {
			continue
		}
		out = append(out, u16...)
	}
	out = append(out, 0)
	return out
}
