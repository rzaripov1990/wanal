package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/rzaripov1990/wanal/internal/analyze"
	"github.com/rzaripov1990/wanal/internal/i18n"
	"github.com/rzaripov1990/wanal/internal/netcheck"
	"github.com/rzaripov1990/wanal/internal/scan"
)

func sample() Data {
	cfg := analyze.DefaultConfig()
	own := scan.BSS{SSID: "Home <b>", BSSID: "20:98:d8:23:b4:4a", Band: scan.Band24, Channel: 2, FreqMHz: 2417, Width: 20, CenterMHz: 2417, RSSI: -40, PHY: "n", Security: scan.SecWPA2}
	nb := scan.BSS{SSID: "Soseд", BSSID: "aa:bb:cc:dd:ee:01", Band: scan.Band24, Channel: 4, FreqMHz: 2427, Width: 20, CenterMHz: 2427, RSSI: -60, PHY: "n", HasLoad: true, Util: 0.41, Security: scan.SecOpen}
	res := &scan.Result{Time: time.Now(), BSS: []scan.BSS{own, nb}, Conn: &scan.Connection{SSID: "Home", BSSID: own.BSSID, Band: scan.Band24, Channel: 2, Width: 20, RSSI: -40, RxMbps: 72, TxMbps: 72}}
	nr := &netcheck.Result{Gateway: "192.168.1.1", GW: &netcheck.Stats{Host: "192.168.1.1", Sent: 25, Recv: 25, Avg: 2, Max: 5, Jitter: 1}}
	rec := analyze.Evaluate(res, nr, "", cfg)
	hist := []analyze.Record{rec}
	return Data{Lang: "ru", Now: time.Now(), History: hist, Advice: analyze.Advise(hist, cfg, time.Now()), Config: cfg,
		Speed: &netcheck.SpeedResult{Time: time.Now(), DownMbps: 93.4, UpMbps: 40.1}}
}

func TestRender(t *testing.T) {
	var buf bytes.Buffer
	if err := Render(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"wanal — отчёт", "Соседние сети", "Загрузка каналов", "История замеров", "93.4", "192.168.1.1", "Soseд"} {
		if !strings.Contains(out, want) {
			t.Errorf("в отчёте нет %q", want)
		}
	}
	if strings.Contains(out, "Home <b>") || !strings.Contains(out, "Home &lt;b&gt;") {
		t.Error("SSID должен экранироваться")
	}
	for _, bad := range []string{"http://", "https://", "<script", "cdn."} {
		if strings.Contains(out, bad) {
			t.Errorf("отчёт не должен содержать внешних ресурсов/скриптов: %q", bad)
		}
	}
}

func TestRenderEnglishAndEmpty(t *testing.T) {
	d := sample()
	d.Lang = "en"
	var buf bytes.Buffer
	if err := Render(&buf, d); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "Nearby networks") {
		t.Error("нет английского текста")
	}
	buf.Reset()
	if err := Render(&buf, Data{Lang: i18n.RU, Now: time.Now(), Config: analyze.DefaultConfig()}); err != nil {
		t.Fatalf("пустой отчёт: %v", err)
	}
}

func TestWriteFile(t *testing.T) {
	p, err := WriteFile(t.TempDir(), sample())
	if err != nil || !strings.HasSuffix(p, "report.html") {
		t.Fatalf("%q %v", p, err)
	}
}
