package analyze

import (
	"math"
	"slices"

	"github.com/rzaripov1990/wanal/internal/scan"
)

// Все каналы, для которых хранятся оценки.
var (
	Channels24 = []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13}
	Channels5  = []int{36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165}
)

// overlap24[Δ] — доля пересечения каналов 2,4 ГГц, разнесённых на Δ номеров.
var overlap24 = [5]float64{1.0, 0.8, 0.5, 0.25, 0.1}

// IsDFS сообщает, что канал 5 ГГц относится к DFS (52–144).
func IsDFS(ch int) bool { return ch >= 52 && ch <= 144 }

// weight — линейная мощность, нормированная так, что −50 dBm = 1.0.
func weight(rssi int) float64 { return math.Pow(10, float64(rssi+50)/10) }

func util(b scan.BSS) float64 {
	if b.HasLoad {
		return b.Util
	}
	return defaultUtil
}

// Part — вклад одного соседа в оценку канала.
type Part struct {
	BSS   scan.BSS
	Score float64
}

// channels24 — 20-МГц каналы, занятые BSS на 2,4 ГГц (при 40 МГц — основной и вторичный).
func channels24(b scan.BSS) []int {
	chs := []int{b.Channel}
	if b.Width >= 40 && b.CenterMHz != 0 && b.FreqMHz != 0 {
		sec := (2*b.CenterMHz - b.FreqMHz - 2407) / 5
		if sec != b.Channel && sec >= 1 && sec <= 14 {
			chs = append(chs, sec)
		}
	}
	return chs
}

func foreign(b scan.BSS, band scan.Band, cfg Config) bool {
	return !b.Own && b.Band == band && b.RSSI >= cfg.MinRSSI
}

// Score24 оценивает помехи на канале ch (2,4 ГГц) и возвращает вклад каждого соседа.
func Score24(bss []scan.BSS, ch int, cfg Config) (float64, []Part) {
	var total float64
	var parts []Part
	for _, b := range bss {
		if !foreign(b, scan.Band24, cfg) {
			continue
		}
		delta := 99
		for _, c := range channels24(b) {
			delta = min(delta, abs(c-ch))
		}
		if delta > 4 {
			continue
		}
		s := weight(b.RSSI) * overlap24[delta] * (1 + util(b))
		total += s
		parts = append(parts, Part{b, s})
	}
	sortParts(parts)
	return total, parts
}

// Block5 возвращает полосу (МГц), которую займёт сеть шириной width с основным каналом ch.
// ok=false — такой ширины на этом канале не бывает.
func Block5(ch, width int) (lo, hi int, ok bool) {
	if width < 20 {
		width = 20
	}
	k := width / 20
	var start int
	switch {
	case ch >= 149:
		start = 149 + (ch-149)/4/k*k*4
	case ch >= 36:
		start = 36 + (ch-36)/4/k*k*4
	default:
		return 0, 0, false
	}
	valid := map[int][]int{
		20:  nil,
		40:  {36, 44, 52, 60, 100, 108, 116, 124, 132, 140, 149, 157},
		80:  {36, 52, 100, 116, 132, 149},
		160: {36, 100, 149},
	}
	if starts, has := valid[width]; !has || (starts != nil && !slices.Contains(starts, start)) {
		return 0, 0, false
	}
	first := 5000 + 5*start
	return first - 10, first - 10 + width, true
}

// Score5 оценивает помехи на 5 ГГц, если сеть будет работать на канале ch с шириной width.
func Score5(bss []scan.BSS, ch, width int, cfg Config) (float64, []Part, bool) {
	clo, chi, ok := Block5(ch, width)
	if !ok {
		return 0, nil, false
	}
	var total float64
	var parts []Part
	for _, b := range bss {
		if !foreign(b, scan.Band5, cfg) {
			continue
		}
		nlo, nhi := b.Span()
		ov := min(chi, nhi) - max(clo, nlo)
		if ov <= 0 {
			continue
		}
		frac := min(1, float64(ov)/float64(min(chi-clo, nhi-nlo)))
		s := weight(b.RSSI) * frac * (1 + util(b))
		total += s
		parts = append(parts, Part{b, s})
	}
	sortParts(parts)
	return total, parts, true
}

func sortParts(p []Part) {
	slices.SortFunc(p, func(a, b Part) int {
		switch {
		case a.Score > b.Score:
			return -1
		case a.Score < b.Score:
			return 1
		}
		return 0
	})
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
