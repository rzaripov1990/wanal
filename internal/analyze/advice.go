package analyze

import (
	"fmt"
	"slices"
	"time"

	"github.com/rzaripov1990/wanal/internal/i18n"
	"github.com/rzaripov1990/wanal/internal/scan"
)

// Level — важность совета.
type Level int

const (
	LevelInfo Level = iota // справка, без уведомления
	LevelTip               // рекомендация
	LevelWarn              // предупреждение
)

// Виды советов (поле Advice.Kind).
const (
	KindChannel24  = "channel24"
	KindChannel5   = "channel5"
	KindSwitch5    = "switch5"
	KindWidth24    = "width24"
	KindSingleBand = "single-band"
	KindPingWiFi   = "ping-wifi"
	KindPingISP    = "ping-isp"
	KindSecOpen    = "sec-open"
	KindSecWEP     = "sec-wep"
	KindSecWPA1    = "sec-wpa1"
	KindSecWPS     = "sec-wps"
	KindInfo5Same  = "info-5-same-block"
)

// Advice — совет пользователю. Тексты хранятся как i18n.Msg и рендерятся на нужном языке.
type Advice struct {
	Kind    string     `json:"kind"`
	Key     string     `json:"key"` // идентификатор для паузы «тот же совет» (вид + цель)
	Level   Level      `json:"level"`
	Title   i18n.Msg   `json:"title"`
	Details []i18n.Msg `json:"details,omitempty"`
	// Confirmed — совет прошёл защиту от ложных срабатываний. Неподтверждённые
	// показываются в отчёте как «наблюдения» и не вызывают уведомление.
	Confirmed bool `json:"confirmed"`
	Seen      int  `json:"seen,omitempty"` // подтверждений
	Of        int  `json:"of,omitempty"`   // замеров в окне
}

// Notify сообщает, нужно ли уведомление (с учётом паузы — см. NotifyList).
func (a Advice) Notify() bool { return a.Confirmed && a.Level != LevelInfo }

// Advise строит советы по истории замеров (hist — по возрастанию времени, последний — текущий).
func Advise(hist []Record, cfg Config, now time.Time) []Advice {
	if len(hist) == 0 {
		return nil
	}
	latest := hist[len(hist)-1]
	window := hist[max(0, len(hist)-WindowScans):]

	var out []Advice
	if a, ok := channelAdvice(window, latest, scan.Band24, cfg); ok {
		out = append(out, a)
	}
	if a, ok := channelAdvice(window, latest, scan.Band5, cfg); ok {
		out = append(out, a)
	}
	if latest.Cur5 != 0 && latest.Same5Block {
		out = append(out, Advice{
			Kind: KindInfo5Same, Key: KindInfo5Same, Level: LevelInfo, Confirmed: true,
			Title: i18n.M("advice.info5same", latest.Width5),
		})
	}
	out = append(out, observationAdvice(window, latest)...)
	out = append(out, securityAdvice(latest)...)

	slices.SortStableFunc(out, func(a, b Advice) int {
		if a.Confirmed != b.Confirmed {
			if a.Confirmed {
				return -1
			}
			return 1
		}
		return int(b.Level) - int(a.Level)
	})
	return out
}

// NotifyList отбирает советы для уведомления: подтверждённые, не информационные и не показанные
// за последние Pause. shown — время последнего показа по Advice.Key.
func NotifyList(advs []Advice, shown map[string]time.Time, now time.Time) []Advice {
	var out []Advice
	for _, a := range advs {
		if !a.Notify() {
			continue
		}
		if t, ok := shown[a.Key]; ok && now.Sub(t) < Pause {
			continue
		}
		out = append(out, a)
	}
	return out
}

type bandSpec struct {
	band  scan.Band
	kind  string
	title string
	table func(Record) Table
	cur   func(Record) int
	allow []int
}

func channelAdvice(window []Record, latest Record, band scan.Band, cfg Config) (Advice, bool) {
	spec := bandSpec{
		band: scan.Band24, kind: KindChannel24, title: "advice.channel24",
		table: func(r Record) Table { return r.Table24 },
		cur:   func(r Record) int { return r.Cur24 },
		allow: cfg.Allowed24,
	}
	if band == scan.Band5 {
		spec = bandSpec{
			band: scan.Band5, kind: KindChannel5, title: "advice.channel5",
			table: func(r Record) Table { return r.Table5 },
			cur:   func(r Record) int { return r.Cur5 },
			allow: cfg.Allowed5,
		}
	}
	cur := spec.cur(latest)
	if cur == 0 {
		return Advice{}, false
	}
	// Замеры окна, где оценка текущего канала известна (свою сеть могли перевести на другой канал —
	// тогда старые замеры всё равно содержат оценки всех каналов).
	var recs []Record
	for _, r := range window {
		t := spec.table(r)
		if _, ok := t[cur]; ok {
			recs = append(recs, r)
		}
	}
	if len(recs) == 0 {
		return Advice{}, false
	}
	latestTab := spec.table(latest)

	type cand struct {
		ch   int
		wins int
		imp  float64 // сумма улучшений в выигранных замерах
	}
	var best *cand
	for _, ch := range spec.allow {
		if ch == cur {
			continue
		}
		if _, ok := latestTab[ch]; !ok {
			continue
		}
		c := cand{ch: ch}
		for _, r := range recs {
			t := spec.table(r)
			curS, candS, ok := t[cur], t[ch], true
			if _, has := t[ch]; !has {
				ok = false
			}
			if !ok || curS < cfg.MinScore {
				continue
			}
			if candS <= curS*(1-cfg.Threshold) {
				c.wins++
				c.imp += (curS - candS) / curS
			}
		}
		if c.wins == 0 {
			continue
		}
		if best == nil || c.wins > best.wins ||
			(c.wins == best.wins && latestTab[c.ch] < latestTab[best.ch]) ||
			(c.wins == best.wins && latestTab[c.ch] == latestTab[best.ch] && abs(c.ch-cur) < abs(best.ch-cur)) {
			cp := c
			best = &cp
		}
	}
	if best == nil {
		return Advice{}, false
	}

	hours := map[int]bool{}
	for _, r := range recs {
		hours[r.Time.Hour()] = true
	}
	confirmed := best.wins >= MinConfirm && len(hours) >= MinHours
	pct := int(best.imp/float64(best.wins)*100 + 0.5)

	a := Advice{
		Kind: spec.kind, Key: fmt.Sprintf("%s:%d", spec.kind, best.ch), Level: LevelTip,
		Title:     i18n.M(spec.title, cur, best.ch, pct),
		Confirmed: confirmed, Seen: best.wins, Of: len(recs),
	}
	a.Details = append(a.Details, i18n.M("detail.interferers", cur, neighborList(latest, spec.band, cur, cfg)))
	a.Details = append(a.Details, i18n.M("detail.interferers", best.ch, neighborList(latest, spec.band, best.ch, cfg)))
	if spec.band == scan.Band5 && IsDFS(best.ch) {
		a.Details = append(a.Details, i18n.M("detail.dfs", best.ch))
	}
	a.Details = append(a.Details, i18n.M("detail.progress", best.wins, len(recs), len(hours)))
	return a, true
}

// neighborList описывает до трёх главных источников помех на канале ch.
func neighborList(r Record, band scan.Band, ch int, cfg Config) i18n.Msg {
	var parts []Part
	if band == scan.Band24 {
		_, parts = Score24(r.BSS, ch, cfg)
	} else {
		_, parts, _ = Score5(r.BSS, ch, max(r.Width5, 20), cfg)
	}
	if len(parts) == 0 {
		return i18n.M("detail.none")
	}
	var msgs []i18n.Msg
	for _, p := range parts[:min(3, len(parts))] {
		msgs = append(msgs, neighborMsg(p.BSS))
	}
	return i18n.M("detail.list", msgs)
}

func neighborMsg(b scan.BSS) i18n.Msg {
	var name any = b.SSID
	if b.SSID == "" {
		name = i18n.M("ssid.hidden")
	}
	var load any
	if b.HasLoad {
		load = i18n.M("load.pct", int(b.Util*100+0.5))
	} else {
		load = i18n.M("load.unknown")
	}
	return i18n.M("nbr", name, b.Channel, b.RSSI, load)
}

// observationAdvice — советы, основанные на повторяющихся условиях (3 из 4 замеров).
func observationAdvice(window []Record, latest Record) []Advice {
	var out []Advice
	for _, obs := range []string{ObsSwitch5, ObsWidth24, ObsSingleBand, ObsPingWiFi, ObsPingISP} {
		seen := 0
		for _, r := range window {
			if r.Has(obs) {
				seen++
			}
		}
		if seen == 0 || !latest.Has(obs) {
			continue
		}
		a, ok := buildObservation(obs, latest)
		if !ok {
			continue
		}
		a.Seen, a.Of = seen, len(window)
		a.Confirmed = seen >= MinConfirm
		out = append(out, a)
	}
	return out
}

func buildObservation(obs string, r Record) (Advice, bool) {
	own := r.OwnBSS()
	switch obs {
	case ObsSwitch5:
		b, ok := primaryOwn(own, scan.Band5, nil)
		if !ok || r.Conn == nil {
			return Advice{}, false
		}
		name := any(b.SSID)
		if b.SSID == "" {
			name = i18n.M("ssid.hidden")
		}
		return Advice{
			Kind: KindSwitch5, Key: KindSwitch5, Level: LevelTip,
			Title:   i18n.M("advice.switch5", name, b.RSSI),
			Details: []i18n.Msg{i18n.M("detail.switch5", r.Conn.RSSI, b.RSSI)},
		}, true
	case ObsWidth24:
		b, ok := primaryOwn(own, scan.Band24, r.Conn)
		if !ok {
			return Advice{}, false
		}
		n := 0
		for _, o := range r.BSS {
			if !o.Own && o.Band == scan.Band24 && o.RSSI >= denseRSSI && abs(o.Channel-b.Channel) <= 4 {
				n++
			}
		}
		return Advice{
			Kind: KindWidth24, Key: KindWidth24, Level: LevelTip,
			Title:   i18n.M("advice.width24"),
			Details: []i18n.Msg{i18n.M("detail.width24", n, b.Channel)},
		}, true
	case ObsSingleBand:
		onlyN := true
		for _, b := range own {
			if b.PHY != "n" && b.PHY != "b/g" {
				onlyN = false
			}
		}
		title := i18n.M("advice.singleband")
		if onlyN {
			title = i18n.M("advice.singleband.n")
		}
		return Advice{
			Kind: KindSingleBand, Key: KindSingleBand, Level: LevelTip,
			Title:   title,
			Details: []i18n.Msg{i18n.M("detail.singleband")},
		}, true
	case ObsPingWiFi:
		gw := r.Net.GW
		return Advice{
			Kind: KindPingWiFi, Key: KindPingWiFi, Level: LevelTip,
			Title: i18n.M("advice.pingwifi", gw.Max, gw.LossPct),
			Details: []i18n.Msg{
				i18n.M("detail.ping", gw.Host, gw.Avg, gw.Max, gw.Jitter, gw.LossPct),
			},
		}, true
	case ObsPingISP:
		gw, in := r.Net.GW, r.Net.Internet()
		return Advice{
			Kind: KindPingISP, Key: KindPingISP, Level: LevelInfo,
			Title: i18n.M("advice.pingisp", gw.Max, in.Max, in.LossPct),
			Details: []i18n.Msg{
				i18n.M("detail.ping", gw.Host, gw.Avg, gw.Max, gw.Jitter, gw.LossPct),
				i18n.M("detail.ping", in.Host, in.Avg, in.Max, in.Jitter, in.LossPct),
			},
		}, true
	}
	return Advice{}, false
}

// securityAdvice — предупреждения о защите своей сети; факты стабильны, подтверждения не требуют.
func securityAdvice(r Record) []Advice {
	var out []Advice
	seen := map[string]bool{}
	add := func(kind, key string, title i18n.Msg, level Level) {
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, Advice{Kind: kind, Key: key, Level: level, Title: title, Confirmed: true})
	}
	for _, b := range r.OwnBSS() {
		name := any(b.SSID)
		if b.SSID == "" {
			name = i18n.M("ssid.hidden")
		}
		switch {
		case b.Security == scan.SecOpen:
			add(KindSecOpen, KindSecOpen+":"+b.SSID, i18n.M("advice.sec.open", name), LevelWarn)
		case b.Security == scan.SecWEP:
			add(KindSecWEP, KindSecWEP+":"+b.SSID, i18n.M("advice.sec.wep", name), LevelWarn)
		case b.Security == scan.SecWPA || b.TKIP:
			add(KindSecWPA1, KindSecWPA1+":"+b.SSID, i18n.M("advice.sec.wpa1", name), LevelWarn)
		}
		if b.WPS {
			add(KindSecWPS, KindSecWPS+":"+b.SSID, i18n.M("advice.sec.wps", name), LevelTip)
		}
	}
	return out
}
