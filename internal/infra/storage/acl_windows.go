//go:build windows

package storage

// ensureSharedWritableACL is intentionally a no-op.
// Configuration is stored per-user under %LOCALAPPDATA%\Vexel with Windows' default
// private user ACL, and C:\ProgramData\Vexel must NEVER be granted BUILTIN\Users Modify
// permissions because VexelService.exe runs as LocalSystem.
func ensureSharedWritableACL(_ string) {}
