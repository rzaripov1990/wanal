//go:build !windows

package netcheck

import "fmt"

func fmtSscanHex(s string, v *uint32) (int, error) { return fmt.Sscanf(s, "%x", v) }
