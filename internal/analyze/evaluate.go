package analyze

import (
	"slices"

	"github.com/rzaripov1990/wanal/internal/netcheck"
	"github.com/rzaripov1990/wanal/internal/scan"
)

// Пороги диагностики пинга, мс / %.
const (
	gwBadMax      = 100.0
	gwBadLoss     = 2.0
	gwBadJitter   = 20.0
	gwGoodMax     = 50.0
	gwGoodLoss    = 1.0
	gwGoodJitter  = 10.0
	netBadMax     = 250.0
	netBadLoss    = 3.0
	netBadJitter  = 40.0
	denseNeighbor = 4   // столько сетей на пересекающихся каналах — «плотный эфир»
	denseRSSI     = -80 // учитываем соседей не слабее
)

// Evaluate превращает результат сканирования в Record: помечает свою сеть, считает оценки
// каналов и подмечает условия для советов. res изменяется (флаги Own), поэтому передавайте копию,
// если исходный результат нужен в первозданном виде.
func Evaluate(res *scan.Result, nr *netcheck.Result, prevPrefix string, cfg Config) Record {
	rec := Record{
		Time:    res.Time,
		Adapter: res.Adapter,
		Limited: res.Limited,
		Conn:    res.Conn,
		Net:     nr,
	}
	rec.OwnPrefix = MarkOwn(res, prevPrefix)
	rec.BSS = slices.Clone(res.BSS)
	own := rec.OwnBSS()

	if b, ok := primaryOwn(own, scan.Band24, res.Conn); ok {
		rec.Cur24, rec.Width24 = b.Channel, b.Width
		rec.Table24 = Table{}
		for _, ch := range Channels24 {
			rec.Table24[ch], _ = Score24(rec.BSS, ch, cfg)
		}
	}
	if b, ok := primaryOwn(own, scan.Band5, res.Conn); ok {
		rec.Cur5, rec.Width5 = b.Channel, max(b.Width, 20)
		rec.Table5 = Table{}
		for _, ch := range Channels5 {
			if s, _, ok := Score5(rec.BSS, ch, rec.Width5, cfg); ok {
				rec.Table5[ch] = s
			}
		}
		rec.Same5Block = same5Block(rec.Cur5, rec.Width5, cfg.Allowed5)
	}
	rec.Obs = observe(rec, own, cfg)
	return rec
}

// same5Block: при ширине ≥40 МГц все разрешённые каналы лежат в том же блоке, что и текущий.
func same5Block(cur, width int, allowed []int) bool {
	if width < 40 {
		return false
	}
	clo, chi, ok := Block5(cur, width)
	if !ok {
		return false
	}
	n := 0
	for _, ch := range allowed {
		lo, hi, ok := Block5(ch, width)
		if !ok {
			continue
		}
		n++
		if lo != clo || hi != chi {
			return false
		}
	}
	return n > 0
}

func observe(rec Record, own []scan.BSS, cfg Config) []string {
	var obs []string

	// Подключены к 2,4 ГГц, а рядом своя 5 ГГц с хорошим сигналом.
	if rec.Conn != nil && rec.Conn.Band == scan.Band24 {
		if b, ok := primaryOwn(own, scan.Band5, nil); ok && b.RSSI >= cfg.Good5RSSI {
			obs = append(obs, ObsSwitch5)
		}
	}

	// 40 МГц на 2,4 ГГц в плотном эфире.
	if b, ok := primaryOwn(own, scan.Band24, rec.Conn); ok && b.Width >= 40 {
		n := 0
		for _, o := range rec.BSS {
			if o.Own || o.Band != scan.Band24 || o.RSSI < denseRSSI {
				continue
			}
			if abs(o.Channel-b.Channel) <= 4 {
				n++
			}
		}
		if n >= denseNeighbor {
			obs = append(obs, ObsWidth24)
		}
	}

	// Роутер без 5 ГГц: своя сеть есть, но только на 2,4 ГГц.
	if len(own) > 0 && !rec.Limited {
		has24, hasHigher := false, false
		for _, b := range own {
			switch b.Band {
			case scan.Band24:
				has24 = true
			case scan.Band5, scan.Band6:
				hasHigher = true
			}
		}
		if has24 && !hasHigher {
			obs = append(obs, ObsSingleBand)
		}
	}

	// Пинг: проблема в Wi-Fi или у провайдера.
	if nr := rec.Net; nr != nil {
		gw, inet := nr.GW, nr.Internet()
		switch {
		case gw.OK() && gwBad(gw):
			obs = append(obs, ObsPingWiFi)
		case gw.OK() && gwGood(gw) && inet.OK() && inetBad(inet):
			obs = append(obs, ObsPingISP)
		}
	}
	return obs
}

func gwBad(s *netcheck.Stats) bool {
	return s.Max >= gwBadMax || s.LossPct >= gwBadLoss || s.Jitter >= gwBadJitter
}

func gwGood(s *netcheck.Stats) bool {
	return s.Max < gwGoodMax && s.LossPct < gwGoodLoss && s.Jitter < gwGoodJitter
}

func inetBad(s *netcheck.Stats) bool {
	return s.Max >= netBadMax || s.LossPct >= netBadLoss || s.Jitter >= netBadJitter
}
