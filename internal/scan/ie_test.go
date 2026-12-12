package scan

import "testing"

func ie(id byte, body ...byte) []byte { return append([]byte{id, byte(len(body))}, body...) }

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func TestParseIEs_BSSLoad(t *testing.T) {
	// 5 станций, загрузка 105/255 ≈ 41%
	info := ParseIEs(ie(11, 5, 0, 105, 0x00, 0x00))
	if !info.HasLoad || info.Stations != 5 || info.Util < 0.41 || info.Util > 0.42 {
		t.Errorf("BSS Load: %+v", info)
	}
	if ParseIEs(ie(11, 5, 0)).HasLoad {
		t.Error("усечённый BSS Load не должен считаться валидным")
	}
}

func TestApply_Width24(t *testing.T) {
	// HT Operation: основной канал 6, вторичный выше, допускается 40 МГц.
	b := BSS{Band: Band24, Channel: 6, FreqMHz: 2437}
	ParseIEs(cat(ie(45, make([]byte, 26)...), ie(61, 6, 0x05, 0, 0, 0))).Apply(&b, true)
	if b.Width != 40 || b.CenterMHz != 2447 || b.PHY != "n" {
		t.Errorf("ожидалось 40 МГц с центром 2447: %+v", b)
	}
	// Вторичный ниже.
	b = BSS{Band: Band24, Channel: 11, FreqMHz: 2462}
	ParseIEs(ie(61, 11, 0x07)).Apply(&b, true)
	if b.Width != 40 || b.CenterMHz != 2452 {
		t.Errorf("ожидалось 40 МГц с центром 2452: %+v", b)
	}
	// Нет флага STA channel width — остаётся 20 МГц.
	b = BSS{Band: Band24, Channel: 1, FreqMHz: 2412}
	ParseIEs(ie(61, 1, 0x01)).Apply(&b, true)
	if b.Width != 20 {
		t.Errorf("ожидалось 20 МГц: %+v", b)
	}
}

func TestApply_Width5(t *testing.T) {
	cases := []struct {
		name         string
		ies          []byte
		ch           int
		wantW, wantC int
	}{
		{"VHT 80, центр 42", ie(192, 1, 42, 0), 36, 80, 5210},
		{"VHT 80, центр 155", ie(192, 1, 155, 0), 149, 80, 5775},
		{"VHT 160 (seg1)", ie(192, 1, 42, 50), 36, 160, 5250},
		{"VHT 160 (width=2)", ie(192, 2, 50, 0), 36, 160, 5250},
		{"HT 40 выше", ie(61, 36, 0x05), 36, 40, 5190},
		{"только 20", ie(61, 36, 0x00), 36, 20, 5180},
	}
	for _, c := range cases {
		b := BSS{Band: Band5, Channel: c.ch, FreqMHz: ChannelToFreq(Band5, c.ch)}
		ParseIEs(c.ies).Apply(&b, true)
		if b.Width != c.wantW || b.CenterMHz != c.wantC {
			t.Errorf("%s: width=%d center=%d, ожидалось %d/%d", c.name, b.Width, b.CenterMHz, c.wantW, c.wantC)
		}
	}
}

func TestParseIEs_HEOperation(t *testing.T) {
	// HE Operation: параметры (bit14 — есть VHT Operation Info), цвет BSS, MCS, VHT info {80 МГц, центр 42}.
	params := uint32(1 << 14)
	he := []byte{36, byte(params), byte(params >> 8), byte(params >> 16), 0x00, 0xfc, 0xff, 1, 42, 0}
	info := ParseIEs(ie(255, he...))
	if !info.HEOp || !info.VHTOp || info.VHTWidth != 1 || info.VHTSeg0 != 42 {
		t.Errorf("HE Operation: %+v", info)
	}
	b := BSS{Band: Band5, Channel: 36, FreqMHz: 5180}
	info.Apply(&b, true)
	if b.PHY != "ax" || b.Width != 80 || b.CenterMHz != 5210 {
		t.Errorf("Apply: %+v", b)
	}
}

func TestParseIEs_HE6GHz(t *testing.T) {
	// 6 ГГц Operation Information: основной канал 5, ширина 80 МГц (код 2), центр 7.
	params := uint32(1 << 17)
	he := []byte{36, byte(params), byte(params >> 8), byte(params >> 16), 0, 0, 0, 5, 2, 7, 0, 0}
	info := ParseIEs(ie(255, he...))
	b := BSS{Band: Band6, Channel: 5, FreqMHz: ChannelToFreq(Band6, 5)}
	info.Apply(&b, true)
	if !info.HE6 || b.Width != 80 || b.CenterMHz != 5985 {
		t.Errorf("6 ГГц: %+v %+v", info, b)
	}
}

func rsn(group byte, pairwise []byte, akm []byte) []byte {
	body := []byte{1, 0, 0x00, 0x0f, 0xac, group, byte(len(pairwise)), 0}
	for _, p := range pairwise {
		body = append(body, 0x00, 0x0f, 0xac, p)
	}
	body = append(body, byte(len(akm)), 0)
	for _, a := range akm {
		body = append(body, 0x00, 0x0f, 0xac, a)
	}
	return ie(48, body...)
}

func TestApply_Security(t *testing.T) {
	cases := []struct {
		name     string
		ies      []byte
		privacy  bool
		wantSec  Security
		wantTKIP bool
	}{
		{"WPA2-CCMP", rsn(4, []byte{4}, []byte{2}), true, SecWPA2, false},
		{"WPA2 с TKIP в группе", rsn(2, []byte{4, 2}, []byte{2}), true, SecWPA2, true},
		{"WPA3 (SAE)", rsn(4, []byte{4}, []byte{8}), true, SecWPA3, false},
		{"WPA2/WPA3 переходный", rsn(4, []byte{4}, []byte{2, 8}), true, SecWPA2, false},
		{"WPA1 (vendor IE)", ie(221, 0x00, 0x50, 0xf2, 1, 1, 0, 0x00, 0x50, 0xf2, 2, 1, 0, 0x00, 0x50, 0xf2, 2, 1, 0, 0x00, 0x50, 0xf2, 2), true, SecWPA, true},
		{"WEP", nil, true, SecWEP, false},
		{"открытая", nil, false, SecOpen, false},
	}
	for _, c := range cases {
		b := BSS{Band: Band24, Channel: 1, FreqMHz: 2412}
		ParseIEs(c.ies).Apply(&b, c.privacy)
		if b.Security != c.wantSec || b.TKIP != c.wantTKIP {
			t.Errorf("%s: security=%v tkip=%v", c.name, b.Security, b.TKIP)
		}
	}
}

func TestParseIEs_WPS(t *testing.T) {
	info := ParseIEs(ie(221, 0x00, 0x50, 0xf2, 4, 0x10, 0x4a, 0, 1, 0x10))
	if !info.WPS {
		t.Error("WPS не определён")
	}
}

func TestParseIEs_Truncated(t *testing.T) {
	full := cat(ie(0, 'a', 'b'), ie(61, 6, 0x05, 0, 0, 0), ie(192, 1, 42, 0), ie(11, 1, 0, 100))
	for i := range len(full) {
		_ = ParseIEs(full[:i]) // не должно паниковать
	}
}

func TestFreqToChannel(t *testing.T) {
	cases := []struct {
		f  int
		b  Band
		ch int
	}{{2412, Band24, 1}, {2462, Band24, 11}, {2484, Band24, 14}, {5180, Band5, 36}, {5825, Band5, 165}, {5955, Band6, 1}}
	for _, c := range cases {
		if b, ch := FreqToChannel(c.f); b != c.b || ch != c.ch {
			t.Errorf("%d → %v/%d, ожидалось %v/%d", c.f, b, ch, c.b, c.ch)
		}
		if got := ChannelToFreq(c.b, c.ch); got != c.f {
			t.Errorf("обратно %v/%d → %d, ожидалось %d", c.b, c.ch, got, c.f)
		}
	}
}
