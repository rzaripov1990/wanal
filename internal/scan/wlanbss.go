package scan

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Разбор WLAN_BSS_LIST / WLAN_BSS_ENTRY из wlanapi.h (x64, sizeof(WLAN_BSS_ENTRY) = 360).
// Вынесен из scan_windows.go, чтобы тестироваться на сохранённых сырых байтах без Windows.
//
//	WLAN_BSS_LIST  { DWORD dwTotalSize; DWORD dwNumberOfItems; WLAN_BSS_ENTRY entries[]; }
//	WLAN_BSS_ENTRY:
//	  +0   DOT11_SSID  { ULONG uSSIDLength; UCHAR ucSSID[32]; }
//	  +36  ULONG uPhyId
//	  +40  UCHAR dot11Bssid[6]
//	  +48  DOT11_BSS_TYPE (int)
//	  +52  DOT11_PHY_TYPE (int)
//	  +56  LONG lRssi
//	  +60  ULONG uLinkQuality
//	  +64  BOOLEAN bInRegDomain
//	  +66  USHORT usBeaconPeriod
//	  +72  ULONGLONG ullTimestamp
//	  +80  ULONGLONG ullHostTimestamp
//	  +88  USHORT usCapabilityInformation
//	  +92  ULONG ulChCenterFrequency  (кГц)
//	  +96  WLAN_RATE_SET { ULONG len; USHORT rates[126]; }  (256 байт)
//	  +352 ULONG ulIeOffset (от начала записи)
//	  +356 ULONG ulIeSize
const (
	wlanBssEntrySize = 360
	wlanBssListHdr   = 8
)

// ErrBadBssList — буфер не похож на WLAN_BSS_LIST.
var ErrBadBssList = errors.New("wlan: malformed WLAN_BSS_LIST")

// ParseWlanBssList разбирает буфер WLAN_BSS_LIST в список BSS.
func ParseWlanBssList(buf []byte) ([]BSS, error) {
	if len(buf) < wlanBssListHdr {
		return nil, ErrBadBssList
	}
	total := int(binary.LittleEndian.Uint32(buf[0:4]))
	n := int(binary.LittleEndian.Uint32(buf[4:8]))
	if total > len(buf) {
		total = len(buf)
	}
	if n < 0 || wlanBssListHdr+n*wlanBssEntrySize > total {
		return nil, fmt.Errorf("%w: %d записей не помещаются в %d байт", ErrBadBssList, n, total)
	}
	out := make([]BSS, 0, n)
	for i := 0; i < n; i++ {
		off := wlanBssListHdr + i*wlanBssEntrySize
		b, err := parseWlanBssEntry(buf[off:total])
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

func parseWlanBssEntry(e []byte) (BSS, error) {
	var b BSS
	if len(e) < wlanBssEntrySize {
		return b, ErrBadBssList
	}
	le := binary.LittleEndian
	ssidLen := int(le.Uint32(e[0:4]))
	if ssidLen > 32 {
		ssidLen = 32
	}
	b.SSID = string(e[4 : 4+ssidLen])
	b.BSSID = NormMAC(e[40:46])
	b.RSSI = int(int32(le.Uint32(e[56:60])))
	capInfo := le.Uint16(e[88:90])
	freqKHz := int(le.Uint32(e[92:96]))
	b.FreqMHz = freqKHz / 1000
	b.Band, b.Channel = FreqToChannel(b.FreqMHz)

	ieOff := int(le.Uint32(e[352:356]))
	ieSize := int(le.Uint32(e[356:360]))
	var ies []byte
	// ulIeOffset отсчитывается от начала записи и может выходить за её 360 байт —
	// IE лежат сразу за последней записью списка. Поэтому берём весь хвост, а не e[:360].
	if ieOff >= 0 && ieSize >= 0 && ieOff+ieSize <= len(e) {
		ies = e[ieOff : ieOff+ieSize]
	}
	ie := ParseIEs(ies)
	ie.Apply(&b, capInfo&0x0010 != 0)
	return b, nil
}

// ParseWlanConnection разбирает WLAN_CONNECTION_ATTRIBUTES (opcode wlan_intf_opcode_current_connection).
// Возвращает ok=false, если интерфейс не подключён.
//
//	+0   WLAN_INTERFACE_STATE isState (1 = connected)
//	+8   WCHAR strProfileName[256]
//	+520 WLAN_ASSOCIATION_ATTRIBUTES:
//	       +0 DOT11_SSID (36) | +36 BssType | +40 BSSID[6] | +48 PhyType | +52 PhyIndex |
//	       +56 ULONG wlanSignalQuality (0..100) | +60 ULONG ulRxRate (кбит/с) | +64 ULONG ulTxRate
func ParseWlanConnection(buf []byte) (*Connection, bool) {
	const assoc = 520
	if len(buf) < assoc+68 {
		return nil, false
	}
	le := binary.LittleEndian
	if le.Uint32(buf[0:4]) != 1 {
		return nil, false
	}
	a := buf[assoc:]
	n := min(int(le.Uint32(a[0:4])), 32)
	c := &Connection{
		SSID:   string(a[4 : 4+n]),
		BSSID:  NormMAC(a[40:46]),
		RSSI:   int(le.Uint32(a[56:60]))/2 - 100,
		RxMbps: float64(le.Uint32(a[60:64])) / 1000,
		TxMbps: float64(le.Uint32(a[64:68])) / 1000,
	}
	return c, true
}
