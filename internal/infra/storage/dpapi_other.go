//go:build !windows

package storage

func encryptSecret(plain string) (string, error) { return plain, nil }
func decryptSecret(val string) (string, error)   { return val, nil }
