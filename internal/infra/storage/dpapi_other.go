//go:build !windows

package storage

func encryptSecret(plain string) string { return plain }
func decryptSecret(val string) string   { return val }
