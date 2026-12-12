package scan

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Разбор JSON, который отдаёт Objective-C мост (corewlan_darwin.m).
// Вынесен из scan_darwin.go, чтобы тестироваться без macOS.

// Коды CWChannelBand / CWChannelWidth из CoreWLAN.
const (
	cwBand24 = 1
	cwBand5  = 2
	cwBand6  = 3
)

var cwWidths = map[int]int{1: 20, 2: 40, 3: 80, 4: 160}

// Статусы CLAuthorizationStatus, при которых macOS отдаёт SSID/BSSID.
func locationGranted(status int) bool { return status == 3 || status == 4 }

type darwinNet struct {
	SSID    string `json:"ssid"`
	BSSID   string `json:"bssid"`
	RSSI    int    `json:"rssi"`
	Noise   int    `json:"noise"`
	Channel int    `json:"channel"`
	Band    int    `json:"band"`
	Width   int    `json:"width"`
	IE      string `json:"ie"`
	Open    bool   `json:"open"`
}

type darwinConn struct {
	SSID   string  `json:"ssid"`
	BSSID  string  `json:"bssid"`
	RSSI   int     `json:"rssi"`
	Noise  int     `json:"noise"`
	Chan   int     `json:"channel"`
	Band   int     `json:"band"`
	Width  int     `json:"width"`
	TxRate float64 `json:"tx_rate"`
}

type darwinResult struct {
	Error     string      `json:"error"`
	ErrorCode int         `json:"error_code"`
	Adapter   string      `json:"adapter"`
	Location  int         `json:"location"`
	Conn      *darwinConn `json:"conn"`
	Networks  []darwinNet `json:"networks"`
}

func cwBand(b int) Band {
	switch b {
	case cwBand24:
		return Band24
	case cwBand5:
		return Band5
	case cwBand6:
		return Band6
	}
	return BandUnknown
}

// ParseDarwinResult превращает JSON моста CoreWLAN в Result.
func ParseDarwinResult(data []byte, now time.Time) (*Result, error) {
	var dr darwinResult
	if err := json.Unmarshal(data, &dr); err != nil {
		return nil, fmt.Errorf("corewlan: %w", err)
	}
	if dr.Error != "" && len(dr.Networks) == 0 {
		switch {
		case dr.Error == "no_interface":
			return nil, ErrNoAdapter
		// kCWOperationNotPermittedErr и ошибки авторизации Apple80211.
		case dr.ErrorCode == -3930 || dr.ErrorCode == -3931 || strings.Contains(strings.ToLower(dr.Error), "not permitted"):
			return nil, ErrPermission
		}
		return nil, fmt.Errorf("corewlan: %s (код %d)", dr.Error, dr.ErrorCode)
	}

	res := &Result{Time: now, Adapter: dr.Adapter}
	withID := 0
	for _, n := range dr.Networks {
		b := BSS{
			SSID: n.SSID, BSSID: strings.ToLower(n.BSSID),
			Band: cwBand(n.Band), Channel: n.Channel, RSSI: n.RSSI, Noise: n.Noise,
		}
		b.FreqMHz = ChannelToFreq(b.Band, b.Channel)
		var ies []byte
		if n.IE != "" {
			ies, _ = base64.StdEncoding.DecodeString(n.IE)
		}
		ie := ParseIEs(ies)
		ie.Apply(&b, !n.Open)
		// Если IE не сообщили ширину (или IE нет) — берём ширину из CoreWLAN.
		if !ie.HTOp && !ie.VHTOp && !ie.HE6 {
			if w := cwWidths[n.Width]; w > b.Width {
				b.Width = w
			}
		}
		if b.BSSID != "" {
			withID++
		}
		res.BSS = append(res.BSS, b)
	}
	// Без геолокации macOS 14+ не раздаёт BSSID — работаем в урезанном режиме.
	res.Limited = len(res.BSS) > 0 && withID == 0

	if c := dr.Conn; c != nil {
		res.Conn = &Connection{
			SSID: c.SSID, BSSID: strings.ToLower(c.BSSID), Band: cwBand(c.Band), Channel: c.Chan,
			Width: cwWidths[c.Width], RSSI: c.RSSI, TxMbps: c.TxRate,
		}
		if res.Conn.BSSID != "" {
			for _, b := range res.BSS {
				if b.BSSID == res.Conn.BSSID {
					res.Conn.PHY, res.Conn.Width = b.PHY, max(res.Conn.Width, b.Width)
					break
				}
			}
		}
	}
	if dr.Error != "" && len(res.BSS) == 0 {
		return res, errors.New(dr.Error)
	}
	return res, nil
}
