// Package store хранит настройки и историю замеров в JSON в папке настроек пользователя.
package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/rzaripov1990/wanal/internal/analyze"
	"github.com/rzaripov1990/wanal/internal/i18n"
	"github.com/rzaripov1990/wanal/internal/netcheck"
)

// Retention — сколько хранить историю.
const Retention = 14 * 24 * time.Hour

const appDirName = "wanal"

// Settings — пользовательские настройки.
type Settings struct {
	ScanIntervalMin int     `json:"scan_interval_min"`
	Allowed24       []int   `json:"allowed_24"`
	Allowed5        []int   `json:"allowed_5"`
	Threshold       float64 `json:"threshold"` // 0.40 = канал должен быть лучше на 40%
	Autostart       bool    `json:"autostart"`
	Lang            string  `json:"lang"`
}

// DefaultSettings — значения по умолчанию из ТЗ.
func DefaultSettings() Settings {
	c := analyze.DefaultConfig()
	return Settings{
		ScanIntervalMin: 30,
		Allowed24:       c.Allowed24,
		Allowed5:        c.Allowed5,
		Threshold:       c.Threshold,
		Lang:            i18n.RU,
	}
}

// Normalize приводит значения к допустимым.
func (s *Settings) Normalize() {
	d := DefaultSettings()
	if s.ScanIntervalMin < 5 {
		s.ScanIntervalMin = d.ScanIntervalMin
	}
	s.ScanIntervalMin = min(s.ScanIntervalMin, 24*60)
	if s.Threshold < 0.05 || s.Threshold > 0.95 {
		s.Threshold = d.Threshold
	}
	s.Allowed24 = keepValid(s.Allowed24, analyze.Channels24, d.Allowed24)
	s.Allowed5 = keepValid(s.Allowed5, analyze.Channels5, d.Allowed5)
	s.Lang = i18n.Normalize(s.Lang)
}

// keepValid оставляет в list только каналы из valid, без повторов, по возрастанию.
// Пустой результат заменяется значением по умолчанию.
func keepValid(list, valid, def []int) []int {
	var out []int
	for _, ch := range list {
		if slices.Contains(valid, ch) && !slices.Contains(out, ch) {
			out = append(out, ch)
		}
	}
	if len(out) == 0 {
		return slices.Clone(def)
	}
	slices.Sort(out)
	return out
}

// Analyze собирает конфигурацию анализатора.
func (s Settings) Analyze() analyze.Config {
	c := analyze.DefaultConfig()
	c.Allowed24, c.Allowed5, c.Threshold = s.Allowed24, s.Allowed5, s.Threshold
	return c
}

// Interval возвращает период сканирования.
func (s Settings) Interval() time.Duration { return time.Duration(s.ScanIntervalMin) * time.Minute }

// state — прочее состояние, переживающее перезапуск.
type state struct {
	Shown map[string]time.Time  `json:"shown"` // когда показан совет (ключ — Advice.Key)
	Speed *netcheck.SpeedResult `json:"speed,omitempty"`
}

// Store — потокобезопасное хранилище.
type Store struct {
	dir string

	mu       sync.Mutex
	settings Settings
	history  []analyze.Record
	st       state
}

// DefaultDir — папка настроек пользователя (%AppData%\wanal, ~/Library/Application Support/wanal).
func DefaultDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, appDirName), nil
}

// Open открывает (и при необходимости создаёт) хранилище в dir. Повреждённые файлы не мешают запуску:
// настройки сбрасываются на умолчания, а битая история игнорируется.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, settings: DefaultSettings(), st: state{Shown: map[string]time.Time{}}}
	if err := readJSON(s.path("settings.json"), &s.settings); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.settings = DefaultSettings()
	}
	s.settings.Normalize()
	if err := readJSON(s.path("history.json"), &s.history); err != nil {
		s.history = nil
	}
	if err := readJSON(s.path("state.json"), &s.st); err != nil || s.st.Shown == nil {
		s.st.Shown = map[string]time.Time{}
	}
	s.prune(time.Now())
	return s, nil
}

func (s *Store) path(name string) string { return filepath.Join(s.dir, name) }

// Dir возвращает папку хранилища.
func (s *Store) Dir() string { return s.dir }

// Settings возвращает копию настроек.
func (s *Store) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.settings
	c.Allowed24, c.Allowed5 = slices.Clone(c.Allowed24), slices.Clone(c.Allowed5)
	return c
}

// UpdateSettings применяет изменение и сохраняет настройки.
func (s *Store) UpdateSettings(fn func(*Settings)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(&s.settings)
	s.settings.Normalize()
	return writeJSON(s.path("settings.json"), s.settings)
}

// AddRecord добавляет замер, удаляет устаревшие и сохраняет историю.
func (s *Store) AddRecord(r analyze.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.history = append(s.history, r)
	s.prune(r.Time)
	return writeJSON(s.path("history.json"), s.history)
}

func (s *Store) prune(now time.Time) {
	cut := now.Add(-Retention)
	s.history = slices.DeleteFunc(s.history, func(r analyze.Record) bool { return r.Time.Before(cut) })
	for k, t := range s.st.Shown {
		if t.Before(cut) {
			delete(s.st.Shown, k)
		}
	}
}

// History возвращает копию истории по возрастанию времени.
func (s *Store) History() []analyze.Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.history)
}

// Shown возвращает копию карты «когда совет был показан».
func (s *Store) Shown() map[string]time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]time.Time, len(s.st.Shown))
	for k, v := range s.st.Shown {
		out[k] = v
	}
	return out
}

// MarkShown запоминает показ совета (запускает паузу 24 часа).
func (s *Store) MarkShown(key string, t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.Shown[key] = t
	return writeJSON(s.path("state.json"), s.st)
}

// SaveSpeed сохраняет последний результат теста скорости.
func (s *Store) SaveSpeed(r netcheck.SpeedResult) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.Speed = &r
	return writeJSON(s.path("state.json"), s.st)
}

// Speed возвращает последний результат теста скорости (nil — не запускался).
func (s *Store) Speed() *netcheck.SpeedResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Speed == nil {
		return nil
	}
	c := *s.st.Speed
	return &c
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// writeJSON пишет через временный файл и rename, чтобы сбой не оставил полфайла.
func writeJSON(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}
