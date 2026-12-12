// Package report строит локальный HTML-отчёт: соседи, загрузка каналов, история и советы.
// Файл самодостаточен: без внешних CDN, скриптов и шрифтов.
package report

import (
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/rzaripov1990/wanal/internal/analyze"
	"github.com/rzaripov1990/wanal/internal/i18n"
	"github.com/rzaripov1990/wanal/internal/netcheck"
	"github.com/rzaripov1990/wanal/internal/scan"
)

//go:embed report.html.tmpl
var tmplSrc string

// Data — всё, что нужно отчёту.
type Data struct {
	Lang    string
	Now     time.Time
	History []analyze.Record // по возрастанию времени
	Advice  []analyze.Advice
	Config  analyze.Config
	Speed   *netcheck.SpeedResult
}

// maxHistoryRows — сколько последних замеров показывать в таблице истории.
const maxHistoryRows = 60

type bar struct {
	Label   string
	Value   string
	Percent float64 // высота 0..100
	Own     bool
	Allowed bool
	DFS     bool
}

type view struct {
	Data
	Latest    *analyze.Record
	Neighbors []scan.BSS
	OwnCount  int
	Bars24    []bar
	Bars5     []bar
	HasBars24 bool
	HasBars5  bool
	Rows      []analyze.Record
	Pings     []pingRow
}

type pingRow struct {
	Name string
	S    *netcheck.Stats
}

func build(d Data) view {
	v := view{Data: d}
	if len(d.History) == 0 {
		return v
	}
	latest := d.History[len(d.History)-1]
	v.Latest = &latest

	v.Neighbors = slices.Clone(latest.BSS)
	slices.SortFunc(v.Neighbors, func(a, b scan.BSS) int {
		switch {
		case a.Band != b.Band:
			return int(a.Band) - int(b.Band)
		case a.Channel != b.Channel:
			return a.Channel - b.Channel
		}
		return b.RSSI - a.RSSI
	})
	for _, b := range latest.BSS {
		if b.Own {
			v.OwnCount++
		}
	}

	v.Bars24 = bars(latest.Table24, analyze.Channels24, latest.Cur24, d.Config.Allowed24, false)
	v.Bars5 = bars(latest.Table5, analyze.Channels5, latest.Cur5, d.Config.Allowed5, true)
	v.HasBars24, v.HasBars5 = len(v.Bars24) > 0, len(v.Bars5) > 0

	rows := d.History
	if len(rows) > maxHistoryRows {
		rows = rows[len(rows)-maxHistoryRows:]
	}
	for i := len(rows) - 1; i >= 0; i-- { // свежие сверху
		v.Rows = append(v.Rows, rows[i])
	}
	if nr := latest.Net; nr != nil {
		if nr.GW != nil {
			v.Pings = append(v.Pings, pingRow{Name: nr.Gateway, S: nr.GW})
		}
		if nr.Cloudflare != nil {
			v.Pings = append(v.Pings, pingRow{Name: nr.Cloudflare.Host, S: nr.Cloudflare})
		}
		if nr.Google != nil {
			v.Pings = append(v.Pings, pingRow{Name: nr.Google.Host, S: nr.Google})
		}
	}
	return v
}

// bars нормирует таблицу оценок в высоты столбцов.
func bars(t analyze.Table, channels []int, cur int, allowed []int, is5 bool) []bar {
	if len(t) == 0 {
		return nil
	}
	maxV := 0.0
	for _, ch := range channels {
		maxV = math.Max(maxV, t[ch])
	}
	var out []bar
	for _, ch := range channels {
		s, ok := t[ch]
		if !ok {
			continue
		}
		pct := 0.0
		if maxV > 0 {
			pct = s / maxV * 100
		}
		out = append(out, bar{
			Label: fmt.Sprint(ch), Value: fmt.Sprintf("%.3f", s), Percent: math.Max(pct, 1),
			Own: ch == cur, Allowed: slices.Contains(allowed, ch), DFS: is5 && analyze.IsDFS(ch),
		})
	}
	return out
}

// Render пишет HTML-отчёт в w.
func Render(w io.Writer, d Data) error {
	lang := i18n.Normalize(d.Lang)
	funcs := template.FuncMap{
		"t":   func(key string, args ...any) string { return i18n.T(lang, key, args...) },
		"msg": func(m i18n.Msg) string { return i18n.Render(lang, m) },
		"band": func(b scan.Band) string {
			if b == scan.Band24 {
				return "2.4"
			}
			return b.String()
		},
		"time":     func(t time.Time) string { return t.Local().Format("02.01 15:04") },
		"timefull": func(t time.Time) string { return t.Local().Format("02.01.2006 15:04:05") },
		"load": func(b scan.BSS) string {
			if !b.HasLoad {
				return i18n.T(lang, "load.none")
			}
			return fmt.Sprintf("%d%% · %d", int(b.Util*100+0.5), b.Stations)
		},
		"ssid": func(b scan.BSS) string {
			if b.SSID == "" {
				return i18n.T(lang, "hidden")
			}
			return b.SSID
		},
		"f0":    func(v float64) string { return fmt.Sprintf("%.0f", v) },
		"f1":    func(v float64) string { return fmt.Sprintf("%.1f", v) },
		"level": func(a analyze.Advice) string { return levelClass(a) },
		"rssiClass": func(r int) string {
			switch {
			case r >= -60:
				return "good"
			case r >= -75:
				return "mid"
			}
			return "bad"
		},
		"seccls": func(b scan.BSS) string {
			if b.Security == scan.SecOpen || b.Security == scan.SecWEP || b.Security == scan.SecWPA || b.TKIP {
				return "bad"
			}
			return ""
		},
		"sec": func(b scan.BSS) string {
			s := b.Security.String()
			if b.TKIP {
				s += "/TKIP"
			}
			if b.WPS {
				s += " +WPS"
			}
			return s
		},
		"ownscore": func(r analyze.Record, band int) string {
			var t analyze.Table
			var ch int
			if band == 24 {
				t, ch = r.Table24, r.Cur24
			} else {
				t, ch = r.Table5, r.Cur5
			}
			if s, ok := t[ch]; ok {
				return fmt.Sprintf("%.3f (%d)", s, ch)
			}
			return "—"
		},
		"gwavg": func(r analyze.Record) string {
			if r.Net != nil && r.Net.GW.OK() {
				return fmt.Sprintf("%.0f / %.0f ms", r.Net.GW.Avg, r.Net.GW.Max)
			}
			return "—"
		},
	}
	tpl, err := template.New("report").Funcs(funcs).Parse(tmplSrc)
	if err != nil {
		return err
	}
	return tpl.Execute(w, build(d))
}

func levelClass(a analyze.Advice) string {
	switch {
	case !a.Confirmed:
		return "watch"
	case a.Level == analyze.LevelWarn:
		return "warn"
	case a.Level == analyze.LevelInfo:
		return "info"
	}
	return "tip"
}

// WriteFile записывает отчёт в dir/report.html и возвращает путь к файлу.
func WriteFile(dir string, d Data) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, "report.html")
	f, err := os.CreateTemp(dir, ".report-*.html")
	if err != nil {
		return "", err
	}
	name := f.Name()
	if err := Render(f, d); err != nil {
		f.Close()
		os.Remove(name)
		return "", err
	}
	if err := f.Close(); err != nil {
		os.Remove(name)
		return "", err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return "", err
	}
	return path, nil
}
