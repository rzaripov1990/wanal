//go:build darwin

package scan

/*
#cgo CFLAGS: -fobjc-arc -Wno-deprecated-declarations
#cgo LDFLAGS: -framework CoreWLAN -framework CoreLocation -framework Foundation
#include <stdlib.h>
#include "corewlan_darwin.h"
*/
import "C"

import (
	"context"
	"time"
	"unsafe"
)

type darwinScanner struct{}

// New создаёт сканер на CoreWLAN. Утилита airport (удалена в macOS 14.4) не используется.
func New() (Scanner, error) { return darwinScanner{}, nil }

func (darwinScanner) Close() error { return nil }

func (darwinScanner) Scan(ctx context.Context) (*Result, error) {
	type out struct {
		res *Result
		err error
	}
	ch := make(chan out, 1)
	go func() {
		cs := C.wa_scan_json()
		defer C.free(unsafe.Pointer(cs))
		res, err := ParseDarwinResult([]byte(C.GoString(cs)), time.Now())
		ch <- out{res, err}
	}()
	select {
	case o := <-ch:
		return o.res, o.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// PrepareAccess запрашивает доступ к геолокации: без него macOS 14+ скрывает SSID/BSSID.
// Приложение должно быть .app-бандлом с NSLocationWhenInUseUsageDescription в Info.plist.
func PrepareAccess() { C.wa_request_location() }

// LocationStatus возвращает CLAuthorizationStatus (см. corewlan_darwin.h).
func LocationStatus() int { return int(C.wa_location_status()) }

var _ = locationGranted
