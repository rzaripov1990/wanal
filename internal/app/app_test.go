package app

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rzaripov1990/wanal/internal/netcheck"
	"github.com/rzaripov1990/wanal/internal/scan"
	"github.com/rzaripov1990/wanal/internal/store"
)

type fakeScanner struct {
	mu   sync.Mutex
	n    int
	base time.Time
	err  error
}

func (f *fakeScanner) Close() error { return nil }

func (f *fakeScanner) Scan(context.Context) (*scan.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	t := f.base.Add(time.Duration(f.n) * 2 * time.Hour)
	f.n++
	mk := func(ssid, bssid string, ch, rssi int) scan.BSS {
		return scan.BSS{SSID: ssid, BSSID: bssid, Band: scan.Band24, Channel: ch, FreqMHz: 2407 + 5*ch,
			Width: 20, CenterMHz: 2407 + 5*ch, RSSI: rssi, PHY: "n", Security: scan.SecWPA2}
	}
	own := mk("Home", "20:98:d8:23:b4:4a", 2, -40)
	bss := []scan.BSS{own, mk("a", "aa:00:00:00:00:01", 4, -60), mk("b", "aa:00:00:00:00:02", 3, -62), mk("c", "aa:00:00:00:00:03", 1, -78)}
	// Свой 5 ГГц присутствует, чтобы не срабатывал совет про однодиапазонный роутер.
	bss = append(bss, scan.BSS{SSID: "Home5", BSSID: "20:98:d8:23:b4:4b", Band: scan.Band5, Channel: 36, FreqMHz: 5180,
		Width: 80, CenterMHz: 5210, RSSI: -70, PHY: "ac", Security: scan.SecWPA2})
	return &scan.Result{Time: t, BSS: bss, Adapter: "fake",
		Conn: &scan.Connection{SSID: "Home", BSSID: own.BSSID, Band: scan.Band24, Channel: 2, Width: 20, RSSI: -40}}, nil
}

func newTestApp(t *testing.T, fs *fakeScanner) (*App, *[]string) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var notes []string
	a := New(st, func() (scan.Scanner, error) { return fs, nil }, func(title, body string) {
		mu.Lock()
		notes = append(notes, body)
		mu.Unlock()
	})
	a.NetCheck = func(context.Context) *netcheck.Result {
		return &netcheck.Result{Gateway: "192.168.1.1", GW: &netcheck.Stats{Host: "192.168.1.1", Sent: 25, Recv: 25, Avg: 2, Max: 4}}
	}
	return a, &notes
}

func TestNotifiesOnceAfterConfirmation(t *testing.T) {
	fs := &fakeScanner{base: time.Now().Add(-10 * time.Hour)}
	a, notes := newTestApp(t, fs)
	ctx := context.Background()

	a.ScanOnce(ctx)
	a.ScanOnce(ctx)
	if len(*notes) != 0 {
		t.Fatalf("уведомление до подтверждения: %v", *notes)
	}
	a.ScanOnce(ctx) // третий замер в разные часы — совет подтверждён
	if len(*notes) != 1 || !strings.Contains((*notes)[0], "Смените канал 2,4 ГГц с 2 на") {
		t.Fatalf("ожидалось одно уведомление о смене канала: %v", *notes)
	}
	a.ScanOnce(ctx) // пауза 24 часа: повтора нет
	if len(*notes) != 1 {
		t.Errorf("повторное уведомление в течение паузы: %v", *notes)
	}
	if got := a.Snapshot().Status; got != StatusYellow {
		t.Errorf("статус %v, ожидался жёлтый (есть совет)", got)
	}
	line := a.StatusLine()
	if !strings.Contains(line, "Канал 2") || !strings.Contains(line, "-40 dBm") || !strings.Contains(line, "пинг 2 мс") {
		t.Errorf("строка статуса: %q", line)
	}
	if len(a.Store.History()) != 4 {
		t.Errorf("в истории %d замеров", len(a.Store.History()))
	}
	path, err := a.WriteReport()
	if err != nil || path == "" {
		t.Errorf("отчёт: %q %v", path, err)
	}
}

func TestScanErrors(t *testing.T) {
	fs := &fakeScanner{base: time.Now(), err: scan.ErrPermission}
	a, notes := newTestApp(t, fs)
	a.ScanOnce(context.Background())
	a.ScanOnce(context.Background())
	if got := a.Snapshot().Status; got != StatusRed {
		t.Errorf("статус %v, ожидался красный", got)
	}
	if len(*notes) != 1 || !strings.Contains((*notes)[0], "Расположение") && !strings.Contains((*notes)[0], "геолокац") {
		t.Errorf("инструкция по разрешениям должна показываться один раз: %v", *notes)
	}
	if h := a.Hint(); h == "" {
		t.Error("в меню должна быть подсказка про разрешения")
	}

	fs.err = errors.New("boom")
	a.ScanOnce(context.Background())
	if !strings.Contains(a.StatusLine(), "boom") {
		t.Errorf("строка статуса: %q", a.StatusLine())
	}
}

func TestNewScannerRetry(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	calls := 0
	fs := &fakeScanner{base: time.Now()}
	a := New(st, func() (scan.Scanner, error) {
		calls++
		if calls < 2 {
			return nil, scan.ErrNoAdapter
		}
		return fs, nil
	}, nil)
	a.NetCheck = func(context.Context) *netcheck.Result { return nil }
	a.ScanOnce(context.Background())
	if !errors.Is(a.Snapshot().Err, scan.ErrNoAdapter) {
		t.Fatalf("err=%v", a.Snapshot().Err)
	}
	a.ScanOnce(context.Background())
	if a.Snapshot().Err != nil || a.Snapshot().Rec == nil {
		t.Errorf("после появления адаптера сканирование должно заработать: %v", a.Snapshot().Err)
	}
}

func TestComputeStatus(t *testing.T) {
	fs := &fakeScanner{base: time.Now()}
	a, _ := newTestApp(t, fs)
	a.ScanOnce(context.Background()) // один замер: советов ещё нет
	if got := a.Snapshot().Status; got != StatusGreen {
		t.Errorf("статус %v, ожидался зелёный", got)
	}
	r := *a.Snapshot().Rec
	r.Conn.RSSI = -80
	if computeStatus(&r, nil, nil) != StatusRed {
		t.Error("очень слабый сигнал — красный")
	}
	r.Conn.RSSI = -70
	if computeStatus(&r, nil, nil) != StatusYellow {
		t.Error("слабый сигнал — жёлтый")
	}
	r.Conn.RSSI = -40
	r.Net = &netcheck.Result{GW: &netcheck.Stats{Sent: 25, Recv: 20, LossPct: 20}}
	if computeStatus(&r, nil, nil) != StatusRed {
		t.Error("потери до роутера — красный")
	}
}
