package scan

import (
	"encoding/binary"
	"os"
	"testing"
)

// Фикстура — реальный буфер WLAN_BSS_LIST, снятый на Windows 11 (Intel AX201) и анонимизированный:
// SSID и MAC заменены, поля WPS обнулены. Структура и IE сохранены байт в байт.
func loadFixture(t *testing.T) []BSS {
	t.Helper()
	raw, err := os.ReadFile("testdata/bsslist_windows.bin")
	if err != nil {
		t.Fatal(err)
	}
	list, err := ParseWlanBssList(raw)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func byBSSID(list []BSS, id string) (BSS, bool) {
	for _, b := range list {
		if b.BSSID == id {
			return b, true
		}
	}
	return BSS{}, false
}

func TestParseWlanBssList_RealCapture(t *testing.T) {
	list := loadFixture(t)
	if len(list) != 15 {
		t.Fatalf("записей: %d, ожидалось 15", len(list))
	}
	cases := []struct {
		bssid   string
		band    Band
		ch, w   int
		center  int
		rssi    int
		phy     string
		hasLoad bool
	}{
		{"02:aa:bb:cc:0a:4b", Band5, 40, 80, 5210, -26, "ac", true},  // подключённая 5 ГГц, VHT 80 МГц
		{"02:aa:bb:cc:0a:4a", Band24, 11, 20, 2462, -18, "n", true},  // 2,4 ГГц того же роутера (…4a/…4b)
		{"02:aa:bb:cc:08:96", Band24, 1, 40, 2422, -69, "n", true},   // HT 40, вторичный канал выше
		{"02:aa:bb:cc:06:1e", Band24, 4, 40, 2437, -67, "n", false},  // HT 40 без BSS Load
		{"02:aa:bb:cc:07:a1", Band5, 48, 160, 5250, -68, "ax", true}, // HE/VHT 160 МГц
		{"02:aa:bb:cc:06:1f", Band5, 52, 80, 5290, -63, "ac", false}, // DFS-канал
		{"02:aa:bb:cc:09:25", Band24, 1, 20, 2412, -74, "ac", true},  // VHT-IE на 2,4 ГГц (Broadcom)
	}
	for _, c := range cases {
		b, ok := byBSSID(list, c.bssid)
		if !ok {
			t.Errorf("%s: не найдена", c.bssid)
			continue
		}
		if b.Band != c.band || b.Channel != c.ch || b.Width != c.w || b.CenterMHz != c.center ||
			b.RSSI != c.rssi || b.PHY != c.phy || b.HasLoad != c.hasLoad {
			t.Errorf("%s: получено band=%v ch=%d w=%d center=%d rssi=%d phy=%s load=%v", c.bssid,
				b.Band, b.Channel, b.Width, b.CenterMHz, b.RSSI, b.PHY, b.HasLoad)
		}
	}
	own, _ := byBSSID(list, "02:aa:bb:cc:0a:4b")
	if own.Util < 0.21 || own.Util > 0.23 {
		t.Errorf("BSS Load: загрузка %.3f, ожидалось ≈0.22", own.Util)
	}
	if own.SSID != "Net11-N" && own.SSID == "" {
		t.Errorf("SSID не разобран: %q", own.SSID)
	}
	if own.Security != SecWPA2 {
		t.Errorf("защита: %v", own.Security)
	}
}

func TestParseWlanBssList_Flags(t *testing.T) {
	list := loadFixture(t)
	tkip, wps := 0, 0
	for _, b := range list {
		if b.TKIP {
			tkip++
		}
		if b.WPS {
			wps++
		}
	}
	if tkip != 2 || wps != 9 {
		t.Errorf("TKIP=%d WPS=%d, ожидалось 2 и 9", tkip, wps)
	}
}

func TestParseWlanBssList_Malformed(t *testing.T) {
	raw, err := os.ReadFile("testdata/bsslist_windows.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseWlanBssList(raw[:4]); err == nil {
		t.Error("ожидалась ошибка для обрезанного заголовка")
	}
	// Заявлено больше записей, чем есть в буфере.
	bad := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint32(bad[4:8], 1000)
	if _, err := ParseWlanBssList(bad); err == nil {
		t.Error("ожидалась ошибка для завышенного числа записей")
	}
	// Обрезка посреди IE не должна вызывать панику.
	for _, cut := range []int{len(raw) - 1, len(raw) - 50, 8 + 360*3 + 10} {
		b := append([]byte(nil), raw[:cut]...)
		binary.LittleEndian.PutUint32(b[0:4], uint32(cut))
		_, _ = ParseWlanBssList(b)
	}
}

func TestParseWlanConnection(t *testing.T) {
	buf := make([]byte, 520+68)
	le := binary.LittleEndian
	le.PutUint32(buf[0:4], 1) // connected
	a := buf[520:]
	le.PutUint32(a[0:4], 7)
	copy(a[4:], "ZuBy_5G")
	copy(a[40:46], []byte{0x20, 0x98, 0xd8, 0x23, 0xb4, 0x4b})
	le.PutUint32(a[56:60], 90) // качество 90% → −55 dBm
	le.PutUint32(a[60:64], 866700)
	le.PutUint32(a[64:68], 780000)
	c, ok := ParseWlanConnection(buf)
	if !ok {
		t.Fatal("подключение не распознано")
	}
	if c.SSID != "ZuBy_5G" || c.BSSID != "20:98:d8:23:b4:4b" || c.RSSI != -55 || c.RxMbps != 866.7 || c.TxMbps != 780 {
		t.Errorf("неверный разбор: %+v", c)
	}
	le.PutUint32(buf[0:4], 0) // disconnected
	if _, ok := ParseWlanConnection(buf); ok {
		t.Error("отключённый интерфейс не должен давать подключение")
	}
}
