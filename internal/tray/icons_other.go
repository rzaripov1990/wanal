//go:build !windows

package tray

func platformIcon(p []byte) []byte { return p }
