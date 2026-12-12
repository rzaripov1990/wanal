package analyze

import (
	"fmt"
	"time"

	"github.com/rzaripov1990/wanal/internal/netcheck"
	"github.com/rzaripov1990/wanal/internal/scan"
)

// Table — оценки помех по номерам каналов (меньше — лучше).
type Table map[int]float64

// Observation-коды: условия, подмеченные в одном замере. Подтверждаются повторением.
const (
	ObsSwitch5    = "switch5"
	ObsWidth24    = "width24"
	ObsSingleBand = "single-band"
	ObsPingWiFi   = "ping-wifi"
	ObsPingISP    = "ping-isp"
)

// Record — один замер: сырой эфир, оценки каналов и подмеченные условия. Хранится в истории.
type Record struct {
	Time      time.Time        `json:"time"`
	Adapter   string           `json:"adapter,omitempty"`
	Limited   bool             `json:"limited,omitempty"`
	Conn      *scan.Connection `json:"conn,omitempty"`
	BSS       []scan.BSS       `json:"bss"`
	Net       *netcheck.Result `json:"net,omitempty"`
	OwnPrefix string           `json:"own_prefix,omitempty"`
	Cur24     int              `json:"cur24,omitempty"` // канал своей сети на 2,4 ГГц (0 — нет)
	Cur5      int              `json:"cur5,omitempty"`
	Width24   int              `json:"width24,omitempty"`
	Width5    int              `json:"width5,omitempty"`
	Table24   Table            `json:"table24,omitempty"`
	Table5    Table            `json:"table5,omitempty"`
	// Same5Block — все разрешённые каналы 5 ГГц лежат в том же блоке, что и текущий:
	// выбор канала не повлияет на помехи.
	Same5Block bool     `json:"same5_block,omitempty"`
	Obs        []string `json:"obs,omitempty"`
}

// Has сообщает, что в замере отмечено условие obs.
func (r Record) Has(obs string) bool {
	for _, o := range r.Obs {
		if o == obs {
			return true
		}
	}
	return false
}

// OwnBSS возвращает BSS своей сети.
func (r Record) OwnBSS() []scan.BSS {
	var out []scan.BSS
	for _, b := range r.BSS {
		if b.Own {
			out = append(out, b)
		}
	}
	return out
}

// macPrefix — первые 5 октетов MAC без бита «локально администрируемый»
// (виртуальные точки роутера, например гостевая сеть, отличаются этим битом).
func macPrefix(bssid string) string {
	m, ok := scan.ParseMAC(bssid)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x", m[0]&^0x02, m[1], m[2], m[3], m[4])
}

// MarkOwn помечает BSS своей сети и возвращает префикс MAC роутера.
// Своя сеть — подключённая BSSID и «родственные» BSSID того же роутера (совпадают первые 5 октетов).
// Если подключения нет, используется prevPrefix из прошлого замера.
// Если ОС скрыла BSSID (Limited), своей считается одна BSS на текущем канале с ближайшим RSSI.
func MarkOwn(res *scan.Result, prevPrefix string) string {
	for i := range res.BSS {
		res.BSS[i].Own = false
	}
	if res.Limited {
		if res.Conn == nil {
			return ""
		}
		best, bestD := -1, 6
		for i, b := range res.BSS {
			if b.Channel != res.Conn.Channel || (res.Conn.Band != scan.BandUnknown && b.Band != res.Conn.Band) {
				continue
			}
			if d := abs(b.RSSI - res.Conn.RSSI); d < bestD {
				best, bestD = i, d
			}
		}
		if best >= 0 {
			res.BSS[best].Own = true
		}
		return ""
	}
	prefix := prevPrefix
	if res.Conn != nil && res.Conn.BSSID != "" {
		prefix = macPrefix(res.Conn.BSSID)
	}
	if prefix == "" {
		return ""
	}
	for i := range res.BSS {
		if macPrefix(res.BSS[i].BSSID) == prefix {
			res.BSS[i].Own = true
		}
	}
	return prefix
}

// primaryOwn выбирает «главную» свою BSS в диапазоне: подключённую, иначе самую сильную.
func primaryOwn(own []scan.BSS, band scan.Band, conn *scan.Connection) (scan.BSS, bool) {
	var best scan.BSS
	found := false
	for _, b := range own {
		if b.Band != band {
			continue
		}
		if conn != nil && b.BSSID != "" && b.BSSID == conn.BSSID {
			return b, true
		}
		if !found || b.RSSI > best.RSSI {
			best, found = b, true
		}
	}
	return best, found
}
