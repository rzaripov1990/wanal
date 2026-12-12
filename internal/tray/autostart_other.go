//go:build !windows && !darwin

package tray

// AutostartEnabled на неподдерживаемых платформах всегда false.
func AutostartEnabled() bool { return false }

// SetAutostart на неподдерживаемых платформах возвращает ErrAutostartUnsupported.
func SetAutostart(bool) error { return ErrAutostartUnsupported }
