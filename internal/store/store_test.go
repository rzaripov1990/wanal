package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rzaripov1990/wanal/internal/analyze"
)

func TestDefaults(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st := s.Settings()
	if st.ScanIntervalMin != 30 || st.Lang != "ru" || st.Threshold != 0.4 || len(st.Allowed5) != 8 {
		t.Errorf("настройки по умолчанию: %+v", st)
	}
}

func TestSettingsPersistAndNormalize(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	if err := s.UpdateSettings(func(x *Settings) {
		x.ScanIntervalMin = 1 // слишком мало
		x.Allowed24 = []int{11, 1, 1, 99}
		x.Allowed5 = nil
		x.Lang = "en-US"
		x.Threshold = 0.5
	}); err != nil {
		t.Fatal(err)
	}
	s2, _ := Open(dir)
	st := s2.Settings()
	if st.ScanIntervalMin != 30 || st.Lang != "en" || st.Threshold != 0.5 {
		t.Errorf("%+v", st)
	}
	if len(st.Allowed24) != 2 || st.Allowed24[0] != 1 || st.Allowed24[1] != 11 {
		t.Errorf("Allowed24: %v", st.Allowed24)
	}
	if len(st.Allowed5) == 0 {
		t.Error("пустой список 5 ГГц должен заменяться умолчанием")
	}
}

func TestHistoryRetention(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	now := time.Now()
	old := analyze.Record{Time: now.Add(-15 * 24 * time.Hour)}
	mid := analyze.Record{Time: now.Add(-13 * 24 * time.Hour), Cur24: 6, Table24: analyze.Table{6: 1.5}}
	for _, r := range []analyze.Record{old, mid, {Time: now}} {
		if err := s.AddRecord(r); err != nil {
			t.Fatal(err)
		}
	}
	h := s.History()
	if len(h) != 2 {
		t.Fatalf("после очистки %d записей, ожидалось 2 (14 дней)", len(h))
	}
	// Перезапуск читает то же самое, таблицы с int-ключами сохраняются.
	s2, _ := Open(dir)
	h2 := s2.History()
	if len(h2) != 2 || h2[0].Table24[6] != 1.5 {
		t.Errorf("история после перезапуска: %+v", h2)
	}
}

func TestShownPersists(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	ts := time.Now().Truncate(time.Second)
	if err := s.MarkShown("channel24:11", ts); err != nil {
		t.Fatal(err)
	}
	s2, _ := Open(dir)
	if got := s2.Shown()["channel24:11"]; !got.Equal(ts) {
		t.Errorf("shown: %v", got)
	}
}

func TestCorruptFilesDoNotBreakStartup(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"settings.json", "history.json", "state.json"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("{не json"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.Settings().ScanIntervalMin != 30 || len(s.History()) != 0 {
		t.Error("ожидались настройки по умолчанию и пустая история")
	}
	if err := s.MarkShown("k", time.Now()); err != nil {
		t.Errorf("запись после повреждённого state: %v", err)
	}
}
