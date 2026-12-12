//go:build !windows && !darwin

package scan

// New на неподдерживаемых платформах возвращает ErrUnsupported.
func New() (Scanner, error) { return nil, ErrUnsupported }

// PrepareAccess — на этой платформе специальных разрешений не требуется.
func PrepareAccess() {}
