//go:build windows

package netcheck

import (
	"errors"

	"golang.org/x/sys/windows"
)

// isRefused распознаёт WSAECONNREFUSED на Windows.
func isRefused(err error) bool { return errors.Is(err, windows.WSAECONNREFUSED) }
