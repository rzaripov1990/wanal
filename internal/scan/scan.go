// Package scan собирает данные об эфире Wi-Fi: список видимых BSS и текущее подключение.
// Платформенные сканеры живут в scan_windows.go и scan_darwin.go, разбор Information Elements — в ie.go.
package scan

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Band — диапазон частот.
type Band int

const (
	BandUnknown Band = 0
	Band24      Band = 24
	Band5       Band = 5
	Band6       Band = 6
)

func (b Band) String() string {
	switch b {
	case Band24:
		return "2.4"
	case Band5:
		return "5"
	case Band6:
		return "6"
	}
	return "?"
}

// Security — уровень защиты сети.
type Security int

const (
	SecUnknown Security = iota
	SecOpen
	SecWEP
	SecWPA  // WPA1
	SecWPA2 // WPA2 (RSN)
	SecWPA3
)

func (s Security) String() string {
	switch s {
	case SecOpen:
		return "open"
	case SecWEP:
		return "WEP"
	case SecWPA:
		return "WPA"
	case SecWPA2:
		return "WPA2"
	case SecWPA3:
		return "WPA3"
	}
	return "?"
}

// BSS — одна точка доступа (BSSID), увиденная при сканировании.
type BSS struct {
	SSID      string   `json:"ssid"`
	BSSID     string   `json:"bssid"` // нижний регистр, "aa:bb:cc:dd:ee:ff"; пусто, если ОС скрыла
	Band      Band     `json:"band"`
	Channel   int      `json:"channel"`  // основной канал
	FreqMHz   int      `json:"freq"`     // частота основного канала
	Width     int      `json:"width"`    // 20/40/80/160
	CenterMHz int      `json:"center"`   // центр занимаемой полосы
	RSSI      int      `json:"rssi"`     // dBm
	Noise     int      `json:"noise"`    // dBm, 0 — неизвестно
	PHY       string   `json:"phy"`      // "a/b/g", "n", "ac", "ax", "be"
	HasLoad   bool     `json:"has_load"` // есть IE BSS Load
	Stations  int      `json:"stations"` // число станций (BSS Load)
	Util      float64  `json:"util"`     // загрузка канала 0..1 (BSS Load)
	Security  Security `json:"security"`
	TKIP      bool     `json:"tkip"` // в наборе шифров есть TKIP
	WPS       bool     `json:"wps"`
	Own       bool     `json:"own"` // заполняется анализатором
}

// Span возвращает занимаемую полосу в МГц [low, high].
func (b BSS) Span() (low, high int) {
	w := b.Width
	if w == 0 {
		w = 20
	}
	c := b.CenterMHz
	if c == 0 {
		c = b.FreqMHz
	}
	return c - w/2, c + w/2
}

// Connection — текущее подключение интерфейса.
type Connection struct {
	SSID     string  `json:"ssid"`
	BSSID    string  `json:"bssid"`
	Band     Band    `json:"band"`
	Channel  int     `json:"channel"`
	Width    int     `json:"width"`
	RSSI     int     `json:"rssi"`
	RxMbps   float64 `json:"rx_mbps"`
	TxMbps   float64 `json:"tx_mbps"`
	PHY      string  `json:"phy"`
	Security string  `json:"security"`
}

// Result — итог одного сканирования.
type Result struct {
	Time    time.Time   `json:"time"`
	BSS     []BSS       `json:"bss"`
	Conn    *Connection `json:"conn"`    // nil — нет подключения
	Limited bool        `json:"limited"` // ОС не отдала SSID/BSSID (macOS без геолокации)
	Adapter string      `json:"adapter"`
}

// Scanner — платформенный сканер.
type Scanner interface {
	Scan(ctx context.Context) (*Result, error)
	Close() error
}

var (
	// ErrPermission — ОС запретила сканирование (Windows 11 24H2: геолокация для настольных приложений).
	ErrPermission = errors.New("wifi scan: access denied")
	// ErrNoAdapter — Wi-Fi адаптер не найден или выключен.
	ErrNoAdapter = errors.New("wifi scan: no wifi adapter")
	// ErrUnsupported — платформа не поддерживается.
	ErrUnsupported = errors.New("wifi scan: unsupported platform")
)

// FreqToChannel переводит частоту (МГц) в номер канала и диапазон.
func FreqToChannel(freq int) (Band, int) {
	switch {
	case freq == 2484:
		return Band24, 14
	case freq >= 2412 && freq <= 2472:
		return Band24, (freq - 2407) / 5
	case freq >= 5160 && freq <= 5885:
		return Band5, (freq - 5000) / 5
	case freq >= 5955 && freq <= 7115:
		return Band6, (freq - 5950) / 5
	}
	return BandUnknown, 0
}

// ChannelToFreq — обратное преобразование.
func ChannelToFreq(b Band, ch int) int {
	switch b {
	case Band24:
		if ch == 14 {
			return 2484
		}
		return 2407 + 5*ch
	case Band5:
		return 5000 + 5*ch
	case Band6:
		return 5950 + 5*ch
	}
	return 0
}

// NormMAC приводит MAC к виду "aa:bb:cc:dd:ee:ff".
func NormMAC(b []byte) string {
	if len(b) != 6 {
		return ""
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}

// ParseMAC разбирает "aa:bb:cc:dd:ee:ff" (или с '-') в 6 байт.
func ParseMAC(s string) ([6]byte, bool) {
	var out [6]byte
	s = strings.ReplaceAll(strings.ToLower(s), "-", ":")
	if _, err := fmt.Sscanf(s, "%02x:%02x:%02x:%02x:%02x:%02x", &out[0], &out[1], &out[2], &out[3], &out[4], &out[5]); err != nil {
		return out, false
	}
	return out, true
}
