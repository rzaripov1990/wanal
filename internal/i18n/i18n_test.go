package i18n

import "testing"

func TestRenderNestedAndFallback(t *testing.T) {
	m := M("detail.interferers", 6, M("detail.list", []Msg{M("nbr", "A", 1, -60, M("load.pct", 41)), M("nbr", M("ssid.hidden"), 6, -70, M("load.unknown"))}))
	got := Render(RU, m)
	want := "На канале 6 мешают: «A» (канал 1, -60 dBm, загрузка 41%); «скрытая сеть» (канал 6, -70 dBm, загрузка неизвестна)"
	if got != want {
		t.Errorf("\n got: %s\nwant: %s", got, want)
	}
	if en := Render(EN, M("load.unknown")); en != "load unknown" {
		t.Errorf("en: %q", en)
	}
	if got := T("xx", "load.unknown"); got != "загрузка неизвестна" {
		t.Errorf("неизвестный язык → русский: %q", got)
	}
	if got := T(RU, "no.such.key"); got != "no.such.key" {
		t.Errorf("нет ключа → сам ключ: %q", got)
	}
}

func TestCatalogsMatch(t *testing.T) {
	ru, en := map[string]bool{}, map[string]bool{}
	for _, k := range Keys(RU) {
		ru[k] = true
	}
	for _, k := range Keys(EN) {
		en[k] = true
	}
	for k := range ru {
		if !en[k] {
			t.Errorf("нет перевода на английский: %s", k)
		}
	}
	for k := range en {
		if !ru[k] {
			t.Errorf("нет русского текста: %s", k)
		}
	}
}
