//go:build !windows

package netcheck

func isRefused(error) bool { return false }
