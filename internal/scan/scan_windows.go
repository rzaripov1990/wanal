//go:build windows

package scan

import (
	"context"
	"fmt"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wlanapi                   = windows.NewLazySystemDLL("wlanapi.dll")
	procWlanOpenHandle        = wlanapi.NewProc("WlanOpenHandle")
	procWlanCloseHandle       = wlanapi.NewProc("WlanCloseHandle")
	procWlanEnumInterfaces    = wlanapi.NewProc("WlanEnumInterfaces")
	procWlanScan              = wlanapi.NewProc("WlanScan")
	procWlanGetNetworkBssList = wlanapi.NewProc("WlanGetNetworkBssList")
	procWlanQueryInterface    = wlanapi.NewProc("WlanQueryInterface")
	procWlanRegisterNotif     = wlanapi.NewProc("WlanRegisterNotification")
	procWlanFreeMemory        = wlanapi.NewProc("WlanFreeMemory")
)

const (
	wlanClientVersion2 = 2

	wlanNotificationSourceACM  = 0x00000008
	wlanNotificationSourceNone = 0

	acmScanComplete = 7
	acmScanFail     = 8

	dot11BssTypeAny = 3

	wlanIntfOpcodeChannelNumber     = 8
	wlanIntfOpcodeCurrentConnection = 7
	wlanIntfOpcodeRSSI              = 0x10000102

	wlanInterfaceStateConnected = 1
)

// guid совпадает по раскладке с windows.GUID.
type guid = windows.GUID

func wlanErr(name string, r uintptr) error {
	if r == 0 {
		return nil
	}
	if r == uintptr(windows.ERROR_ACCESS_DENIED) {
		return fmt.Errorf("%s: %w", name, ErrPermission)
	}
	return fmt.Errorf("%s: %w", name, syscall.Errno(r))
}

type windowsScanner struct {
	mu     sync.Mutex
	handle uintptr
}

// New создаёт Windows-сканер на Native Wifi API. Права администратора не нужны.
func New() (Scanner, error) {
	var negotiated, h uint32
	r, _, _ := procWlanOpenHandle.Call(wlanClientVersion2, 0,
		uintptr(unsafe.Pointer(&negotiated)), uintptr(unsafe.Pointer(&h)))
	if err := wlanErr("WlanOpenHandle", r); err != nil {
		// Служба WlanSvc не запущена — на ПК без Wi-Fi.
		if r == uintptr(windows.ERROR_SERVICE_NOT_ACTIVE) {
			return nil, ErrNoAdapter
		}
		return nil, err
	}
	return &windowsScanner{handle: uintptr(h)}, nil
}

func (s *windowsScanner) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handle != 0 {
		procWlanCloseHandle.Call(s.handle, 0)
		s.handle = 0
	}
	return nil
}

type wlanIface struct {
	guid      guid
	desc      string
	connected bool
}

func (s *windowsScanner) interfaces() ([]wlanIface, error) {
	var list unsafe.Pointer
	r, _, _ := procWlanEnumInterfaces.Call(s.handle, 0, uintptr(unsafe.Pointer(&list)))
	if err := wlanErr("WlanEnumInterfaces", r); err != nil {
		return nil, err
	}
	defer procWlanFreeMemory.Call(uintptr(list))
	// WLAN_INTERFACE_INFO_LIST { DWORD n; DWORD idx; WLAN_INTERFACE_INFO[] }
	// WLAN_INTERFACE_INFO { GUID; WCHAR desc[256]; DWORD state } = 532 байта
	const infoSize = 16 + 512 + 4
	n := int(*(*uint32)(list))
	out := make([]wlanIface, 0, n)
	for i := range n {
		p := unsafe.Add(list, 8+i*infoSize)
		var it wlanIface
		it.guid = *(*guid)(p)
		desc := unsafe.Slice((*uint16)(unsafe.Add(p, 16)), 256)
		it.desc = windows.UTF16ToString(desc)
		it.connected = *(*uint32)(unsafe.Add(p, 16+512)) == wlanInterfaceStateConnected
		out = append(out, it)
	}
	return out, nil
}

// Колбэк уведомлений: один на процесс (число слотов windows.NewCallback ограничено).
var (
	cbOnce    sync.Once
	cbPtr     uintptr
	cbMu      sync.Mutex
	cbWaiters = map[guid]chan uint32{}
)

func notifyCallback() uintptr {
	cbOnce.Do(func() {
		cbPtr = windows.NewCallback(func(dataAddr uintptr, _ uintptr) uintptr {
			data := *(*unsafe.Pointer)(unsafe.Pointer(&dataAddr))
			// WLAN_NOTIFICATION_DATA { DWORD source; DWORD code; GUID iface; DWORD size; PVOID data }
			source := *(*uint32)(data)
			code := *(*uint32)(unsafe.Add(data, 4))
			if source != wlanNotificationSourceACM || (code != acmScanComplete && code != acmScanFail) {
				return 0
			}
			g := *(*guid)(unsafe.Add(data, 8))
			cbMu.Lock()
			ch := cbWaiters[g]
			cbMu.Unlock()
			if ch != nil {
				select {
				case ch <- code:
				default:
				}
			}
			return 0
		})
	})
	return cbPtr
}

func (s *windowsScanner) Scan(ctx context.Context) (*Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handle == 0 {
		return nil, fmt.Errorf("scanner closed")
	}
	ifs, err := s.interfaces()
	if err != nil {
		return nil, err
	}
	if len(ifs) == 0 {
		return nil, ErrNoAdapter
	}
	pick := ifs[0]
	for _, it := range ifs {
		if it.connected {
			pick = it
			break
		}
	}

	res := &Result{Time: time.Now(), Adapter: pick.desc}

	// Запрашиваем свежее сканирование и ждём уведомление (до ~5 с).
	// Если запрос отклонён из-за частоты сканов или уведомление не пришло — берём кэш драйвера.
	scanErr := s.requestScan(ctx, pick.guid)
	if scanErr != nil && scanErr == ErrPermission {
		return nil, ErrPermission
	}

	bss, err := s.bssList(pick.guid)
	if err != nil {
		return nil, err
	}
	res.BSS = bss
	res.Conn = s.connection(pick.guid)
	if res.Conn != nil {
		for i := range res.BSS {
			if res.BSS[i].BSSID == res.Conn.BSSID {
				b := res.BSS[i]
				res.Conn.PHY, res.Conn.Width = b.PHY, b.Width
				res.Conn.Band, res.Conn.Channel = b.Band, b.Channel
				break
			}
		}
	}
	// Список пуст при активном подключении — типичный признак отказа в геолокации на Windows 11 24H2+.
	if len(res.BSS) == 0 && res.Conn != nil {
		return res, ErrPermission
	}
	return res, nil
}

func (s *windowsScanner) requestScan(ctx context.Context, g guid) error {
	done := make(chan uint32, 1)
	cbMu.Lock()
	cbWaiters[g] = done
	cbMu.Unlock()
	defer func() {
		cbMu.Lock()
		delete(cbWaiters, g)
		cbMu.Unlock()
	}()

	var prev uint32
	r, _, _ := procWlanRegisterNotif.Call(s.handle, wlanNotificationSourceACM, 1,
		notifyCallback(), 0, 0, uintptr(unsafe.Pointer(&prev)))
	registered := r == 0
	if registered {
		defer procWlanRegisterNotif.Call(s.handle, wlanNotificationSourceNone, 1, 0, 0, 0, 0)
	}

	r, _, _ = procWlanScan.Call(s.handle, uintptr(unsafe.Pointer(&g)), 0, 0, 0)
	if err := wlanErr("WlanScan", r); err != nil {
		if r == uintptr(windows.ERROR_ACCESS_DENIED) {
			return ErrPermission
		}
		return err
	}
	if !registered {
		// Без уведомлений просто ждём типичную длительность скана.
		select {
		case <-time.After(4 * time.Second):
		case <-ctx.Done():
			return ctx.Err()
		}
		return nil
	}
	select {
	case <-done:
		return nil
	case <-time.After(5 * time.Second):
		return fmt.Errorf("scan timeout")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *windowsScanner) bssList(g guid) ([]BSS, error) {
	var list unsafe.Pointer
	r, _, _ := procWlanGetNetworkBssList.Call(s.handle, uintptr(unsafe.Pointer(&g)), 0,
		dot11BssTypeAny, 0, 0, uintptr(unsafe.Pointer(&list)))
	if err := wlanErr("WlanGetNetworkBssList", r); err != nil {
		return nil, err
	}
	defer procWlanFreeMemory.Call(uintptr(list))
	total := int(*(*uint32)(list))
	buf := make([]byte, total)
	copy(buf, unsafe.Slice((*byte)(list), total))
	// Отладка: сохранить сырой буфер для фикстур тестов (см. internal/scan/testdata).
	if p := os.Getenv("WANAL_DUMP_RAW"); p != "" {
		_ = os.WriteFile(p, buf, 0o600)
	}
	return ParseWlanBssList(buf)
}

// connection читает текущее подключение; nil — если интерфейс не подключён.
func (s *windowsScanner) connection(g guid) *Connection {
	var size uint32
	var data unsafe.Pointer
	r, _, _ := procWlanQueryInterface.Call(s.handle, uintptr(unsafe.Pointer(&g)),
		wlanIntfOpcodeCurrentConnection, 0, uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&data)), 0)
	if r != 0 || data == nil {
		return nil
	}
	defer procWlanFreeMemory.Call(uintptr(data))
	buf := make([]byte, size)
	copy(buf, unsafe.Slice((*byte)(data), size))
	c, ok := ParseWlanConnection(buf)
	if !ok {
		return nil
	}
	// Номер канала от драйвера (диапазон уточняется по BSS из списка в Scan).
	var csz uint32
	var cdata unsafe.Pointer
	r, _, _ = procWlanQueryInterface.Call(s.handle, uintptr(unsafe.Pointer(&g)),
		wlanIntfOpcodeChannelNumber, 0, uintptr(unsafe.Pointer(&csz)), uintptr(unsafe.Pointer(&cdata)), 0)
	if r == 0 && cdata != nil {
		if csz >= 4 {
			c.Channel = int(*(*uint32)(cdata))
		}
		procWlanFreeMemory.Call(uintptr(cdata))
	}
	// Точный RSSI в dBm (качество 0..100 в ParseWlanConnection — запасной вариант).
	var rsz uint32
	var rdata unsafe.Pointer
	r, _, _ = procWlanQueryInterface.Call(s.handle, uintptr(unsafe.Pointer(&g)),
		wlanIntfOpcodeRSSI, 0, uintptr(unsafe.Pointer(&rsz)), uintptr(unsafe.Pointer(&rdata)), 0)
	if r == 0 && rdata != nil {
		if rsz >= 4 {
			c.RSSI = int(*(*int32)(rdata))
		}
		procWlanFreeMemory.Call(uintptr(rdata))
	}
	return c
}

// PrepareAccess — на Windows специальных разрешений не запрашиваем:
// при отказе (24H2+) сканер вернёт ErrPermission, а приложение покажет инструкцию.
func PrepareAccess() {}
