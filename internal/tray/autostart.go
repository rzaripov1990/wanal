package tray

import "errors"

// ErrAutostartUnsupported — автозапуск не поддерживается на этой платформе.
var ErrAutostartUnsupported = errors.New("autostart: unsupported platform")
