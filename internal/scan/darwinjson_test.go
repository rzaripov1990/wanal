package scan

import (
	"encoding/base64"
	"errors"
	"fmt"
	"testing"
	"time"
)

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func TestParseDarwinResult_Authorized(t *testing.T) {
	// IE соседа: SSID, HT Operation (канал 6, 40 МГц, вторичный выше), BSS Load, RSN/PSK.
	ies := cat(ie(0, 'N', 'e', 't'), ie(61, 6, 0x05, 0, 0, 0), ie(11, 7, 0, 128, 0, 0), rsn(4, []byte{4}, []byte{2}))
	// IE 5 ГГц: VHT 80 МГц с центром 42.
	ies5 := cat(ie(61, 36, 0x05, 0, 0, 0), ie(191, make([]byte, 12)...), ie(192, 1, 42, 0))
	js := fmt.Sprintf(`{
	  "adapter":"en0","location":4,
	  "conn":{"ssid":"Home","bssid":"20:98:D8:23:B4:4B","rssi":-45,"noise":-92,"channel":36,"band":2,"width":3,"tx_rate":866},
	  "networks":[
	    {"ssid":"Net","bssid":"AA:BB:CC:DD:EE:01","rssi":-60,"noise":-92,"channel":6,"band":1,"width":2,"ie":"%s","open":false},
	    {"ssid":"Home","bssid":"20:98:D8:23:B4:4B","rssi":-45,"noise":-92,"channel":36,"band":2,"width":3,"ie":"%s","open":false},
	    {"ssid":"Cafe","bssid":"AA:BB:CC:DD:EE:02","rssi":-70,"noise":-92,"channel":1,"band":1,"width":1,"ie":"","open":true}
	  ]}`, b64(ies), b64(ies5))
	res, err := ParseDarwinResult([]byte(js), time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if res.Limited {
		t.Error("с BSSID режим не урезанный")
	}
	if len(res.BSS) != 3 || res.Adapter != "en0" {
		t.Fatalf("BSS=%d adapter=%q", len(res.BSS), res.Adapter)
	}
	n := res.BSS[0]
	if n.BSSID != "aa:bb:cc:dd:ee:01" || n.Band != Band24 || n.Channel != 6 || n.FreqMHz != 2437 ||
		n.Width != 40 || n.CenterMHz != 2447 || !n.HasLoad || n.Security != SecWPA2 || n.PHY != "n" {
		t.Errorf("сосед 2,4: %+v", n)
	}
	h := res.BSS[1]
	if h.Band != Band5 || h.Width != 80 || h.CenterMHz != 5210 || h.PHY != "ac" {
		t.Errorf("своя 5 ГГц: %+v", h)
	}
	if o := res.BSS[2]; o.Security != SecOpen || o.Width != 20 {
		t.Errorf("открытая сеть без IE: %+v", o)
	}
	c := res.Conn
	if c == nil || c.BSSID != "20:98:d8:23:b4:4b" || c.Channel != 36 || c.Band != Band5 || c.Width != 80 || c.RSSI != -45 || c.PHY != "ac" {
		t.Errorf("подключение: %+v", c)
	}
}

func TestParseDarwinResult_LimitedNoBSSID(t *testing.T) {
	// macOS 14+ без геолокации: SSID/BSSID пустые, но канал, ширина и RSSI есть.
	js := `{"adapter":"en0","location":0,
	  "conn":{"ssid":"","bssid":"","rssi":-50,"noise":-90,"channel":6,"band":1,"width":2,"tx_rate":144},
	  "networks":[
	    {"ssid":"","bssid":"","rssi":-52,"channel":6,"band":1,"width":2,"ie":"","open":false},
	    {"ssid":"","bssid":"","rssi":-75,"channel":11,"band":1,"width":1,"ie":"","open":false}]}`
	res, err := ParseDarwinResult([]byte(js), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !res.Limited {
		t.Error("ожидался урезанный режим")
	}
	if res.BSS[0].Width != 40 {
		t.Errorf("без IE ширина берётся из CoreWLAN: %d", res.BSS[0].Width)
	}
	if res.Conn == nil || res.Conn.BSSID != "" || res.Conn.Channel != 6 {
		t.Errorf("подключение: %+v", res.Conn)
	}
}

func TestParseDarwinResult_Errors(t *testing.T) {
	cases := []struct {
		js   string
		want error
	}{
		{`{"error":"no_interface","networks":[]}`, ErrNoAdapter},
		{`{"error":"Operation not permitted","error_code":-3930,"networks":[]}`, ErrPermission},
	}
	for _, c := range cases {
		if _, err := ParseDarwinResult([]byte(c.js), time.Now()); !errors.Is(err, c.want) {
			t.Errorf("%s: err=%v, ожидалось %v", c.js, err, c.want)
		}
	}
	if _, err := ParseDarwinResult([]byte(`{"error":"boom","error_code":5,"networks":[]}`), time.Now()); err == nil {
		t.Error("ожидалась ошибка")
	}
	if _, err := ParseDarwinResult([]byte(`не json`), time.Now()); err == nil {
		t.Error("ожидалась ошибка разбора")
	}
}

func TestLocationGranted(t *testing.T) {
	for st, want := range map[int]bool{-1: false, 0: false, 1: false, 2: false, 3: true, 4: true} {
		if locationGranted(st) != want {
			t.Errorf("status %d", st)
		}
	}
}
