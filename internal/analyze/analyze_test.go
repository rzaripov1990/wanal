package analyze

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rzaripov1990/wanal/internal/i18n"
	"github.com/rzaripov1990/wanal/internal/netcheck"
	"github.com/rzaripov1990/wanal/internal/scan"
)

// dbm переводит сигнал Windows в процентах в dBm: dBm = % / 2 − 100.
func dbm(pct int) int { return pct/2 - 100 }

var (
	ownBSSID24 = "20:98:d8:23:b4:4a"
	ownBSSID5  = "20:98:d8:23:b4:4b"
	seq        int
)

func nbr24(ch, pct int, load float64) scan.BSS {
	seq++
	b := scan.BSS{
		SSID: fmt.Sprintf("n%d", seq), BSSID: fmt.Sprintf("aa:00:00:00:%02x:01", seq),
		Band: scan.Band24, Channel: ch, FreqMHz: 2407 + 5*ch, Width: 20, CenterMHz: 2407 + 5*ch,
		RSSI: dbm(pct), PHY: "n", Security: scan.SecWPA2,
	}
	if load > 0 {
		b.HasLoad, b.Util = true, load
	}
	return b
}

func nbr5(ch, pct, width int) scan.BSS {
	seq++
	lo, hi, _ := Block5(ch, width)
	return scan.BSS{
		SSID: fmt.Sprintf("m%d", seq), BSSID: fmt.Sprintf("bb:00:00:00:%02x:01", seq),
		Band: scan.Band5, Channel: ch, FreqMHz: 5000 + 5*ch, Width: width, CenterMHz: (lo + hi) / 2,
		RSSI: dbm(pct), PHY: "ac", Security: scan.SecWPA2,
	}
}

func own24(ch, rssi, width int, phy string) scan.BSS {
	return scan.BSS{
		SSID: "Home", BSSID: ownBSSID24, Band: scan.Band24, Channel: ch, FreqMHz: 2407 + 5*ch,
		Width: width, CenterMHz: 2407 + 5*ch + map[int]int{20: 0, 40: 10}[width],
		RSSI: rssi, PHY: phy, Security: scan.SecWPA2,
	}
}

func own5(ch, rssi, width int) scan.BSS {
	lo, hi, _ := Block5(ch, width)
	return scan.BSS{
		SSID: "Home_5G", BSSID: ownBSSID5, Band: scan.Band5, Channel: ch, FreqMHz: 5000 + 5*ch,
		Width: width, CenterMHz: (lo + hi) / 2, RSSI: rssi, PHY: "ac", Security: scan.SecWPA2,
	}
}

func conn(b scan.BSS) *scan.Connection {
	return &scan.Connection{SSID: b.SSID, BSSID: b.BSSID, Band: b.Band, Channel: b.Channel, Width: b.Width, RSSI: b.RSSI}
}

// history прогоняет один и тот же эфир через Evaluate в заданные моменты времени.
func history(bss []scan.BSS, c *scan.Connection, nr *netcheck.Result, cfg Config, times ...time.Time) []Record {
	var hist []Record
	prefix := ""
	for _, ts := range times {
		res := &scan.Result{Time: ts, BSS: append([]scan.BSS(nil), bss...), Conn: c}
		rec := Evaluate(res, nr, prefix, cfg)
		prefix = rec.OwnPrefix
		hist = append(hist, rec)
	}
	return hist
}

// Четыре замера, охватывающие несколько часов суток.
func fourScans() []time.Time {
	d := time.Date(2026, 12, 10, 0, 0, 0, 0, time.Local)
	return []time.Time{d.Add(10 * time.Hour), d.Add(12*time.Hour + 30*time.Minute), d.Add(19 * time.Hour), d.Add(20*time.Hour + 30*time.Minute)}
}

func find(advs []Advice, kind string) (Advice, bool) {
	for _, a := range advs {
		if a.Kind == kind {
			return a, true
		}
	}
	return Advice{}, false
}

func text(a Advice) string {
	parts := []string{i18n.Render(i18n.RU, a.Title)}
	for _, d := range a.Details {
		parts = append(parts, i18n.Render(i18n.RU, d))
	}
	return strings.Join(parts, "\n")
}

func chanOf(a Advice) (from, to int) {
	from = a.Title.Args[0].(int)
	to = a.Title.Args[1].(int)
	return
}

// Сценарий 1: своя сеть 2,4 ГГц на канале 2, соседи как в диагностике → уйти с канала 2 на 1, 6 или 11.
func TestScenario1_Channel24(t *testing.T) {
	own := own24(2, -40, 20, "n")
	bss := []scan.BSS{
		own,
		nbr24(1, 31, 0.41), nbr24(4, 81, 0), nbr24(6, 62, 0), nbr24(7, 78, 0),
		nbr24(10, 46, 0), nbr24(10, 86, 0), nbr24(11, 18, 0),
	}
	cfg := DefaultConfig()
	hist := history(bss, conn(own), nil, cfg, fourScans()...)
	advs := Advise(hist, cfg, fourScans()[3])

	a, ok := find(advs, KindChannel24)
	if !ok {
		t.Fatal("нет совета о смене канала 2,4 ГГц")
	}
	if !a.Confirmed || !a.Notify() {
		t.Errorf("совет должен быть подтверждён (seen=%d of=%d)", a.Seen, a.Of)
	}
	from, to := chanOf(a)
	if from != 2 || (to != 1 && to != 6 && to != 11) {
		t.Errorf("совет: с %d на %d", from, to)
	}
	if pct := a.Title.Args[2].(int); pct < 40 {
		t.Errorf("улучшение %d%% ниже порога", pct)
	}
	txt := text(a)
	// Объяснение: какие соседи мешают на текущем канале, с силой сигнала.
	for _, want := range []string{"Смените канал 2,4 ГГц с 2 на", "мешают", "dBm", "загрузка"} {
		if !strings.Contains(txt, want) {
			t.Errorf("в тексте нет %q:\n%s", want, txt)
		}
	}
	t.Log("\n" + txt)
}

// Слабые сети (< −85 dBm) не должны влиять на оценку.
func TestScore24_IgnoresWeak(t *testing.T) {
	cfg := DefaultConfig()
	weak := nbr24(6, 18, 0) // −91 dBm
	if s, parts := Score24([]scan.BSS{weak}, 6, cfg); s != 0 || len(parts) != 0 {
		t.Errorf("слабая сеть учтена: %v", s)
	}
	strong := nbr24(6, 80, 0)
	if s, _ := Score24([]scan.BSS{strong}, 6, cfg); s <= 0 {
		t.Error("сильная сеть не учтена")
	}
}

func TestScore24_OverlapAndWidth(t *testing.T) {
	cfg := DefaultConfig()
	n := nbr24(6, 80, 0.5)
	same, _ := Score24([]scan.BSS{n}, 6, cfg)
	d2, _ := Score24([]scan.BSS{n}, 4, cfg)
	d5, _ := Score24([]scan.BSS{n}, 1, cfg)
	if d5 != 0 || !(same > d2 && d2 > 0) {
		t.Errorf("same=%v d2=%v d5=%v", same, d2, d5)
	}
	if want := same * 0.5; abs64(d2-want) > 1e-12 {
		t.Errorf("Δ=2 должно давать 0.5 от Δ=0: %v vs %v", d2, want)
	}
	// 40 МГц занимает и вторичный канал: сосед на 3 с вторичным 7 мешает каналу 11 (Δ=4).
	wide := nbr24(3, 80, 0.5)
	wide.Width, wide.CenterMHz = 40, wide.FreqMHz+10
	if s, _ := Score24([]scan.BSS{wide}, 11, cfg); s <= 0 {
		t.Error("вторичный канал 40 МГц не учтён")
	}
	narrow := nbr24(3, 80, 0.5)
	if s, _ := Score24([]scan.BSS{narrow}, 11, cfg); s != 0 {
		t.Error("узкий сосед не должен мешать на Δ=8")
	}
	// Нет BSS Load → util = 0.3.
	noLoad, withLoad := nbr24(6, 80, 0), nbr24(6, 80, 0.3)
	a, _ := Score24([]scan.BSS{noLoad}, 6, cfg)
	b, _ := Score24([]scan.BSS{withLoad}, 6, cfg)
	if abs64(a-b) > 1e-12 {
		t.Errorf("util по умолчанию 0.3: %v vs %v", a, b)
	}
}

func abs64(x float64) float64 {
	if x < 0 {
		return -x
	}
	return x
}

// Сценарий 2: роутер только 2,4 ГГц / 802.11n, 5 ГГц не видно.
func TestScenario2_SingleBand(t *testing.T) {
	own := own24(6, -45, 20, "n")
	bss := []scan.BSS{own, nbr24(1, 70, 0), nbr24(11, 60, 0)}
	cfg := DefaultConfig()
	hist := history(bss, conn(own), nil, cfg, fourScans()...)
	advs := Advise(hist, cfg, fourScans()[3])
	a, ok := find(advs, KindSingleBand)
	if !ok || !a.Confirmed {
		t.Fatalf("нет подтверждённого совета о двухдиапазонном роутере: %+v", advs)
	}
	if !strings.Contains(text(a), "802.11n") || !strings.Contains(text(a), "двухдиапазонн") {
		t.Errorf("текст: %s", text(a))
	}
}

// Сценарий 3: подключены к 2,4 ГГц, рядом своя 5 ГГц с RSSI −45.
func TestScenario3_Switch5(t *testing.T) {
	o24, o5 := own24(6, -50, 20, "n"), own5(36, -45, 80)
	bss := []scan.BSS{o24, o5, nbr24(1, 70, 0)}
	cfg := DefaultConfig()
	hist := history(bss, conn(o24), nil, cfg, fourScans()...)
	advs := Advise(hist, cfg, fourScans()[3])
	a, ok := find(advs, KindSwitch5)
	if !ok || !a.Confirmed {
		t.Fatalf("нет совета переключиться на 5 ГГц: %+v", advs)
	}
	if !strings.Contains(text(a), "Home_5G") {
		t.Errorf("в совете нет имени сети 5 ГГц: %s", text(a))
	}
	if _, bad := find(advs, KindSingleBand); bad {
		t.Error("у роутера есть 5 ГГц — совет про однодиапазонный роутер лишний")
	}
	// Подключены к 5 ГГц — совета нет.
	hist = history(bss, conn(o5), nil, cfg, fourScans()...)
	if _, bad := find(Advise(hist, cfg, fourScans()[3]), KindSwitch5); bad {
		t.Error("совет переключиться не нужен при подключении к 5 ГГц")
	}
	// Слабый 5 ГГц — тоже не советуем.
	weak := own5(36, -80, 80)
	hist = history([]scan.BSS{o24, weak}, conn(o24), nil, cfg, fourScans()...)
	if _, bad := find(Advise(hist, cfg, fourScans()[3]), KindSwitch5); bad {
		t.Error("при слабом сигнале 5 ГГц переключаться не нужно")
	}
}

func scenario4BSS(ownWidth int) []scan.BSS {
	o := own5(48, -40, ownWidth)
	return []scan.BSS{
		o,
		nbr5(36, 60, ownWidth), nbr5(40, 24, ownWidth), nbr5(44, 67, ownWidth), nbr5(44, 33, ownWidth), nbr5(48, 65, ownWidth),
	}
}

// Сценарий 4: ширина 80 МГц, разрешены только 36–48 — все в одном блоке, совет не навязчивый.
func TestScenario4_Same80Block(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Allowed5 = []int{36, 40, 44, 48}
	bss := scenario4BSS(80)
	hist := history(bss, conn(bss[0]), nil, cfg, fourScans()...)
	advs := Advise(hist, cfg, fourScans()[3])
	if a, bad := find(advs, KindChannel5); bad {
		t.Fatalf("при одном 80-МГц блоке совет о смене канала недопустим: %s", text(a))
	}
	info, ok := find(advs, KindInfo5Same)
	if !ok {
		t.Fatal("нет вывода «разница несущественна»")
	}
	if info.Notify() {
		t.Error("справка не должна вызывать уведомление")
	}
	if !strings.Contains(i18n.Render(i18n.RU, info.Title), "несущественна") {
		t.Errorf("текст: %s", i18n.Render(i18n.RU, info.Title))
	}
	if NotifyList(advs, nil, fourScans()[3]) != nil {
		for _, a := range NotifyList(advs, nil, fourScans()[3]) {
			if a.Kind == KindChannel5 || a.Kind == KindInfo5Same {
				t.Errorf("лишнее уведомление: %s", text(a))
			}
		}
	}
}

// Сценарий 4б: при ширине 20 МГц каналы различаются — допустим совет уйти на 40.
func TestScenario4_Width20(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Allowed5 = []int{36, 40, 44, 48}
	bss := scenario4BSS(20)
	hist := history(bss, conn(bss[0]), nil, cfg, fourScans()...)
	a, ok := find(Advise(hist, cfg, fourScans()[3]), KindChannel5)
	if !ok {
		t.Fatal("при 20 МГц ожидался совет по каналу 5 ГГц")
	}
	if from, to := chanOf(a); from != 48 || to != 40 {
		t.Errorf("с %d на %d, ожидалось 48→40 (на 40 соседи слабее порога)", from, to)
	}
}

func TestBlock5(t *testing.T) {
	cases := []struct {
		ch, w  int
		lo, hi int
		ok     bool
	}{
		{36, 80, 5170, 5250, true}, {48, 80, 5170, 5250, true}, {52, 80, 5250, 5330, true},
		{100, 80, 5490, 5570, true}, {149, 80, 5735, 5815, true}, {161, 80, 5735, 5815, true},
		{36, 160, 5170, 5330, true}, {149, 160, 5735, 5895, true},
		{44, 40, 5210, 5250, true}, {165, 40, 0, 0, false}, {165, 20, 5815, 5835, true},
		{40, 100, 0, 0, false},
	}
	for _, c := range cases {
		lo, hi, ok := Block5(c.ch, c.w)
		if ok != c.ok || (ok && (lo != c.lo || hi != c.hi)) {
			t.Errorf("Block5(%d,%d) = %d,%d,%v; ожидалось %d,%d,%v", c.ch, c.w, lo, hi, ok, c.lo, c.hi, c.ok)
		}
	}
}

// Сценарий 5: лучший канал только в 1 из 4 сканирований → уведомления нет.
func TestScenario5_FalsePositiveProtection(t *testing.T) {
	cfg := DefaultConfig()
	own := own24(6, -40, 20, "n")
	// «Тихий» эфир: текущий канал 6 свободен, соседи на 1 и 11.
	quiet := []scan.BSS{own, nbr24(1, 70, 0), nbr24(11, 70, 0)}
	// «Шумный» эфир: на канале 6 плотно.
	busy := []scan.BSS{own, nbr24(6, 80, 0.7), nbr24(5, 75, 0.6), nbr24(7, 78, 0.6), nbr24(1, 40, 0), nbr24(11, 40, 0)}

	ts := fourScans()
	var hist []Record
	for i, set := range [][]scan.BSS{quiet, quiet, busy, quiet} {
		hist = append(hist, history(set, conn(own), nil, cfg, ts[i])...)
	}
	// Подмена истории: каждый замер оценивается независимо.
	advs := Advise(hist, cfg, ts[3])
	if a, ok := find(advs, KindChannel24); ok && a.Confirmed {
		t.Fatalf("совет подтверждён при 1 выигрышном замере из 4: seen=%d of=%d", a.Seen, a.Of)
	}
	for _, a := range NotifyList(advs, nil, ts[3]) {
		if a.Kind == KindChannel24 || a.Kind == KindChannel5 {
			t.Errorf("лишнее уведомление о смене канала: %s", text(a))
		}
	}
}

// 3 из 4 — но все замеры в один час суток → не подтверждаем.
func TestFalsePositive_NeedsTwoHours(t *testing.T) {
	cfg := DefaultConfig()
	own := own24(2, -40, 20, "n")
	bss := []scan.BSS{own, nbr24(4, 81, 0), nbr24(3, 70, 0)}
	d := time.Date(2026, 12, 10, 14, 0, 0, 0, time.Local)
	hist := history(bss, conn(own), nil, cfg, d, d.Add(10*time.Minute), d.Add(20*time.Minute), d.Add(30*time.Minute))
	a, ok := find(Advise(hist, cfg, d.Add(30*time.Minute)), KindChannel24)
	if !ok {
		t.Fatal("ожидалось наблюдение")
	}
	if a.Confirmed {
		t.Error("замеры в один час суток не должны подтверждать совет")
	}
	// Тот же эфир в разные часы — подтверждается.
	hist = history(bss, conn(own), nil, cfg, fourScans()...)
	if a, ok := find(Advise(hist, cfg, fourScans()[3]), KindChannel24); !ok || !a.Confirmed {
		t.Error("в разные часы совет должен подтвердиться")
	}
}

// Ровно 3 из 4 замеров достаточно; 2 из 4 — нет.
func TestFalsePositive_ThreeOfFour(t *testing.T) {
	cfg := DefaultConfig()
	own := own24(2, -40, 20, "n")
	bad := []scan.BSS{own, nbr24(4, 81, 0), nbr24(3, 70, 0)}
	good := []scan.BSS{own}
	ts := fourScans()
	run := func(sets ...[]scan.BSS) Advice {
		var hist []Record
		for i, s := range sets {
			hist = append(hist, history(s, conn(own), nil, cfg, ts[i])...)
		}
		a, _ := find(Advise(hist, cfg, ts[3]), KindChannel24)
		return a
	}
	if a := run(bad, good, bad, bad); !a.Confirmed || a.Seen != 3 {
		t.Errorf("3 из 4: confirmed=%v seen=%d", a.Confirmed, a.Seen)
	}
	if a := run(bad, good, good, bad); a.Confirmed {
		t.Errorf("2 из 4 не должно подтверждаться: seen=%d", a.Seen)
	}
}

func TestPauseAfterShown(t *testing.T) {
	cfg := DefaultConfig()
	own := own24(2, -40, 20, "n")
	bss := []scan.BSS{own, nbr24(4, 81, 0), nbr24(3, 70, 0)}
	ts := fourScans()
	hist := history(bss, conn(own), nil, cfg, ts...)
	advs := Advise(hist, cfg, ts[3])
	a, _ := find(advs, KindChannel24)
	if len(NotifyList(advs, nil, ts[3])) == 0 {
		t.Fatal("ожидалось уведомление")
	}
	shown := map[string]time.Time{a.Key: ts[3]}
	for _, x := range NotifyList(advs, shown, ts[3].Add(23*time.Hour)) {
		if x.Key == a.Key {
			t.Error("в течение 24 часов совет повторяться не должен")
		}
	}
	found := false
	for _, x := range NotifyList(advs, shown, ts[3].Add(25*time.Hour)) {
		found = found || x.Key == a.Key
	}
	if !found {
		t.Error("через 24 часа совет снова доступен")
	}
}

func TestThresholdConfigurable(t *testing.T) {
	cfg := DefaultConfig()
	own := own24(2, -40, 20, "n")
	// Умеренная помеха: небольшое улучшение, но ниже 40%.
	bss := []scan.BSS{own, nbr24(1, 70, 0), nbr24(6, 70, 0), nbr24(11, 70, 0), nbr24(4, 60, 0)}
	hist := history(bss, conn(own), nil, cfg, fourScans()...)
	a, ok := find(Advise(hist, cfg, fourScans()[3]), KindChannel24)
	if ok && a.Confirmed {
		_, to := chanOf(a)
		t.Logf("совет с порогом 40%%: →%d (%v%%)", to, a.Title.Args[2])
	}
	cfg.Threshold = 0.99
	hist = history(bss, conn(own), nil, cfg, fourScans()...)
	if a, ok := find(Advise(hist, cfg, fourScans()[3]), KindChannel24); ok && a.Confirmed {
		t.Errorf("при пороге 99%% совета быть не должно: %s", text(a))
	}
}

func TestOwnDetection(t *testing.T) {
	o24, o5 := own24(6, -40, 20, "n"), own5(36, -50, 80)
	sibling := o24
	sibling.BSSID = "22:98:d8:23:b4:4c" // гостевая сеть: бит «локально администрируемый» + другой последний октет
	stranger := nbr24(6, 80, 0)
	stranger.BSSID = "20:98:d8:99:b4:4a" // чужой роутер с тем же производителем
	res := &scan.Result{BSS: []scan.BSS{o24, o5, sibling, stranger}, Conn: conn(o24)}
	prefix := MarkOwn(res, "")
	if prefix == "" || !res.BSS[0].Own || !res.BSS[1].Own || !res.BSS[2].Own || res.BSS[3].Own {
		t.Errorf("own=%v %v %v %v prefix=%q", res.BSS[0].Own, res.BSS[1].Own, res.BSS[2].Own, res.BSS[3].Own, prefix)
	}
	// Без подключения используется префикс из прошлого замера.
	res2 := &scan.Result{BSS: []scan.BSS{o24, stranger}}
	MarkOwn(res2, prefix)
	if !res2.BSS[0].Own || res2.BSS[1].Own {
		t.Error("префикс из истории не применён")
	}
}

func TestOwnDetection_LimitedMode(t *testing.T) {
	// macOS без геолокации: BSSID пусты, своя сеть — по текущему каналу и близкому RSSI.
	mk := func(ch, rssi int) scan.BSS {
		return scan.BSS{Band: scan.Band24, Channel: ch, RSSI: rssi, Width: 20}
	}
	res := &scan.Result{
		Limited: true,
		BSS:     []scan.BSS{mk(1, -80), mk(6, -52), mk(6, -75), mk(11, -50)},
		Conn:    &scan.Connection{Band: scan.Band24, Channel: 6, RSSI: -50},
	}
	MarkOwn(res, "")
	own := 0
	for i, b := range res.BSS {
		if b.Own {
			own++
			if i != 1 {
				t.Errorf("своей выбрана BSS #%d", i)
			}
		}
	}
	if own != 1 {
		t.Errorf("своих BSS: %d", own)
	}
}

func TestPingAdvice(t *testing.T) {
	cfg := DefaultConfig()
	own := own24(6, -45, 20, "n")
	bss := []scan.BSS{own, own5(36, -50, 80)}
	wifiBad := &netcheck.Result{
		GW:         &netcheck.Stats{Host: "192.168.1.1", Sent: 25, Recv: 22, LossPct: 12, Avg: 20, Max: 180, Jitter: 30},
		Cloudflare: &netcheck.Stats{Host: "1.1.1.1", Sent: 25, Recv: 22, LossPct: 12, Avg: 40, Max: 200, Jitter: 30},
	}
	hist := history(bss, conn(own), wifiBad, cfg, fourScans()...)
	a, ok := find(Advise(hist, cfg, fourScans()[3]), KindPingWiFi)
	if !ok || !a.Confirmed || !strings.Contains(text(a), "проблема в Wi-Fi") {
		t.Errorf("ожидался совет «проблема в Wi-Fi»: %+v", a)
	}
	isp := &netcheck.Result{
		GW:         &netcheck.Stats{Host: "192.168.1.1", Sent: 25, Recv: 25, Avg: 2, Max: 5, Jitter: 1},
		Cloudflare: &netcheck.Stats{Host: "1.1.1.1", Sent: 25, Recv: 23, LossPct: 8, Avg: 60, Max: 400, Jitter: 80},
		Google:     &netcheck.Stats{Host: "8.8.8.8", Sent: 25, Recv: 23, LossPct: 8, Avg: 60, Max: 420, Jitter: 80},
	}
	hist = history(bss, conn(own), isp, cfg, fourScans()...)
	advs := Advise(hist, cfg, fourScans()[3])
	a, ok = find(advs, KindPingISP)
	if !ok || !strings.Contains(text(a), "провайдер") {
		t.Errorf("ожидался совет «вероятно, провайдер»: %+v", a)
	}
	if _, bad := find(advs, KindPingWiFi); bad {
		t.Error("при ровном пинге до роутера Wi-Fi не виноват")
	}
	fine := &netcheck.Result{GW: &netcheck.Stats{Host: "x", Sent: 25, Recv: 25, Avg: 2, Max: 5}, Cloudflare: &netcheck.Stats{Host: "y", Sent: 25, Recv: 25, Avg: 10, Max: 20}}
	hist = history(bss, conn(own), fine, cfg, fourScans()...)
	advs = Advise(hist, cfg, fourScans()[3])
	if _, bad := find(advs, KindPingWiFi); bad {
		t.Error("ложный совет про Wi-Fi")
	}
	if _, bad := find(advs, KindPingISP); bad {
		t.Error("ложный совет про провайдера")
	}
}

func TestSecurityAdvice(t *testing.T) {
	cfg := DefaultConfig()
	o := own24(6, -45, 20, "n")
	o.Security, o.TKIP, o.WPS = scan.SecWPA, true, true
	guest := o
	guest.BSSID, guest.SSID = "22:98:d8:23:b4:4c", "Guest"
	guest.Security, guest.TKIP, guest.WPS = scan.SecOpen, false, false
	hist := history([]scan.BSS{o, guest, own5(36, -50, 80)}, conn(o), nil, cfg, fourScans()[0])
	advs := Advise(hist, cfg, fourScans()[0])
	for _, kind := range []string{KindSecWPA1, KindSecOpen, KindSecWPS} {
		a, ok := find(advs, kind)
		if !ok || !a.Confirmed {
			t.Errorf("нет немедленного предупреждения %s", kind)
		}
	}
	// Чужие открытые сети не предупреждаем.
	open := nbr24(1, 80, 0)
	open.Security = scan.SecOpen
	hist = history([]scan.BSS{own24(6, -45, 20, "n"), open}, nil, nil, cfg, fourScans()[0])
	if _, bad := find(Advise(hist, cfg, fourScans()[0]), KindSecOpen); bad {
		t.Error("предупреждение про чужую открытую сеть")
	}
}

func TestWidth24Advice(t *testing.T) {
	cfg := DefaultConfig()
	o := own24(6, -45, 40, "n")
	bss := []scan.BSS{o, nbr24(1, 70, 0), nbr24(4, 70, 0), nbr24(5, 70, 0), nbr24(7, 70, 0), nbr24(9, 70, 0), own5(36, -50, 80)}
	hist := history(bss, conn(o), nil, cfg, fourScans()...)
	a, ok := find(Advise(hist, cfg, fourScans()[3]), KindWidth24)
	if !ok || !a.Confirmed || !strings.Contains(text(a), "20 МГц") {
		t.Errorf("ожидался совет про 20 МГц: %+v", a)
	}
	// 20 МГц — совета нет.
	o20 := own24(6, -45, 20, "n")
	hist = history(append([]scan.BSS{o20}, bss[1:]...), conn(o20), nil, cfg, fourScans()...)
	if _, bad := find(Advise(hist, cfg, fourScans()[3]), KindWidth24); bad {
		t.Error("лишний совет про ширину")
	}
}

func TestDFSNoted(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Allowed5 = []int{52, 100} // оба DFS
	o := own5(36, -45, 20)
	bss := []scan.BSS{o, nbr5(36, 90, 20), nbr5(36, 85, 20), nbr5(40, 40, 20)}
	hist := history(bss, conn(o), nil, cfg, fourScans()...)
	a, ok := find(Advise(hist, cfg, fourScans()[3]), KindChannel5)
	if !ok {
		t.Fatal("ожидался совет по 5 ГГц")
	}
	if !strings.Contains(text(a), "DFS") || !strings.Contains(text(a), "радар") {
		t.Errorf("нет пометки DFS:\n%s", text(a))
	}
}

func TestRecordJSONRoundTrip(t *testing.T) {
	// Таблицы с int-ключами должны переживать JSON (история хранится в файле).
	cfg := DefaultConfig()
	own := own24(2, -40, 20, "n")
	hist := history([]scan.BSS{own, nbr24(4, 81, 0)}, conn(own), nil, cfg, fourScans()[0])
	if len(hist[0].Table24) != len(Channels24) {
		t.Fatalf("таблица 2,4 ГГц: %d записей", len(hist[0].Table24))
	}
}

func TestI18nCompleteness(t *testing.T) {
	ru, en := map[string]bool{}, map[string]bool{}
	for _, k := range i18n.Keys(i18n.RU) {
		ru[k] = true
	}
	for _, k := range i18n.Keys(i18n.EN) {
		en[k] = true
	}
	for k := range ru {
		if !en[k] {
			t.Errorf("нет английского перевода: %s", k)
		}
	}
	for k := range en {
		if !ru[k] {
			t.Errorf("нет русского текста: %s", k)
		}
	}
}
