// Package app связывает сканер, анализ, хранилище и уведомления в один цикл работы приложения.
// Здесь нет кода трея и платформ: интерфейс подписывается на изменения через OnChange.
package app

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/rzaripov1990/wanal/internal/analyze"
	"github.com/rzaripov1990/wanal/internal/i18n"
	"github.com/rzaripov1990/wanal/internal/netcheck"
	"github.com/rzaripov1990/wanal/internal/report"
	"github.com/rzaripov1990/wanal/internal/scan"
	"github.com/rzaripov1990/wanal/internal/store"
)

// Status — общее состояние для иконки в трее.
type Status int

const (
	StatusUnknown Status = iota
	StatusGreen
	StatusYellow
	StatusRed
)

// Пороги состояния: сигнал слабее — жёлтый/красный; потери до роутера.
const (
	rssiYellow = -67
	rssiRed    = -78
	lossRed    = 5.0
	maxNotify  = 3 // уведомлений за один замер
)

// Snapshot — последнее известное состояние для интерфейса.
type Snapshot struct {
	Rec      *analyze.Record
	Advice   []analyze.Advice
	Err      error
	Status   Status
	Scanning bool
	Speed    *netcheck.SpeedResult
	SpeedRun bool
	// SpeedErr — ошибка последнего теста скорости.
	SpeedErr string
}

// App — ядро приложения.
type App struct {
	Store *store.Store
	// NewScanner создаёт сканер; вызывается повторно, пока не получится (адаптер могли включить позже).
	NewScanner func() (scan.Scanner, error)
	// Notify показывает системное уведомление.
	Notify func(title, body string)
	// NetCheck измеряет качество связи; по умолчанию — netcheck.Run (в тестах подменяется).
	NetCheck func(ctx context.Context) *netcheck.Result
	// OnChange вызывается после любого изменения Snapshot (из любой горутины).
	OnChange func()

	trigger chan struct{}

	mu      sync.Mutex
	scanner scan.Scanner
	snap    Snapshot
	permMsg bool // инструкция про права уже показана уведомлением
}

// New создаёт приложение.
func New(st *store.Store, newScanner func() (scan.Scanner, error), notify func(title, body string)) *App {
	a := &App{Store: st, NewScanner: newScanner, Notify: notify, trigger: make(chan struct{}, 1)}
	a.NetCheck = func(ctx context.Context) *netcheck.Result { return netcheck.Run(ctx, netcheck.DefaultCount) }
	a.snap.Speed = st.Speed()
	return a
}

// Snapshot возвращает копию текущего состояния.
func (a *App) Snapshot() Snapshot {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.snap
}

func (a *App) changed() {
	if a.OnChange != nil {
		a.OnChange()
	}
}

// Trigger просит выполнить сканирование как можно скорее (кнопка «Сканировать сейчас»).
func (a *App) Trigger() {
	select {
	case a.trigger <- struct{}{}:
	default:
	}
}

// Run — основной цикл: первое сканирование сразу, затем по интервалу из настроек и по Trigger.
func (a *App) Run(ctx context.Context) {
	defer a.closeScanner()
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-a.trigger:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		}
		a.ScanOnce(ctx)
		timer.Reset(a.Store.Settings().Interval())
	}
}

func (a *App) closeScanner() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.scanner != nil {
		a.scanner.Close()
		a.scanner = nil
	}
}

func (a *App) getScanner() (scan.Scanner, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.scanner != nil {
		return a.scanner, nil
	}
	s, err := a.NewScanner()
	if err != nil {
		return nil, err
	}
	a.scanner = s
	return s, nil
}

// ScanOnce выполняет полный цикл: скан эфира, пинги, анализ, сохранение, уведомления.
func (a *App) ScanOnce(ctx context.Context) {
	a.mu.Lock()
	if a.snap.Scanning {
		a.mu.Unlock()
		return
	}
	a.snap.Scanning = true
	a.mu.Unlock()
	a.changed()
	defer func() {
		a.mu.Lock()
		a.snap.Scanning = false
		a.mu.Unlock()
		a.changed()
	}()

	sc, err := a.getScanner()
	if err != nil {
		a.fail(err)
		return
	}
	scanCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	res, err := sc.Scan(scanCtx)
	cancel()
	if err != nil && (res == nil || !errors.Is(err, scan.ErrPermission)) {
		a.fail(err)
		return
	}
	permErr := err // ErrPermission при пустом списке: показываем подсказку, но данные (подключение) сохраняем

	var nr *netcheck.Result
	if res.Conn != nil {
		pingCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		nr = a.NetCheck(pingCtx)
		cancel()
	}

	st := a.Store.Settings()
	cfg := st.Analyze()
	hist := a.Store.History()
	prefix := ""
	if len(hist) > 0 {
		prefix = hist[len(hist)-1].OwnPrefix
	}
	rec := analyze.Evaluate(res, nr, prefix, cfg)
	if permErr == nil || len(rec.BSS) > 0 {
		_ = a.Store.AddRecord(rec) // сбой записи не должен ломать работу: история останется в памяти
		hist = append(hist, rec)
	}
	advs := analyze.Advise(hist, cfg, rec.Time)

	a.mu.Lock()
	a.snap.Rec = &rec
	a.snap.Advice = advs
	a.snap.Err = permErr
	a.snap.Status = computeStatus(&rec, advs, permErr)
	a.mu.Unlock()

	if permErr != nil {
		a.notifyPermission(st.Lang)
	}
	a.notifyAdvice(advs, st.Lang, rec.Time)
}

func (a *App) fail(err error) {
	a.mu.Lock()
	a.snap.Err = err
	a.snap.Status = StatusRed
	a.mu.Unlock()
	if errors.Is(err, scan.ErrPermission) {
		a.notifyPermission(a.Store.Settings().Lang)
	}
}

func (a *App) notifyPermission(lang string) {
	a.mu.Lock()
	done := a.permMsg
	a.permMsg = true
	a.mu.Unlock()
	if !done && a.Notify != nil {
		a.Notify(i18n.T(lang, "notify.title"), i18n.T(lang, PermKey()))
	}
}

// PermKey — ключ инструкции по разрешениям для текущей ОС.
func PermKey() string {
	if runtime.GOOS == "darwin" {
		return "err.perm.darwin"
	}
	return "err.perm.windows"
}

func (a *App) notifyAdvice(advs []analyze.Advice, lang string, now time.Time) {
	list := analyze.NotifyList(advs, a.Store.Shown(), now)
	for i, adv := range list {
		if i >= maxNotify {
			break
		}
		if a.Notify != nil {
			a.Notify(i18n.T(lang, "notify.title"), AdviceText(lang, adv, 1))
		}
		_ = a.Store.MarkShown(adv.Key, now)
	}
}

// AdviceText — заголовок совета и до maxDetails пояснений.
func AdviceText(lang string, a analyze.Advice, maxDetails int) string {
	parts := []string{i18n.Render(lang, a.Title)}
	for i, d := range a.Details {
		if i >= maxDetails {
			break
		}
		parts = append(parts, i18n.Render(lang, d))
	}
	return strings.Join(parts, "\n")
}

// computeStatus: красный — нет связи или плохо до роутера; жёлтый — слабый сигнал или есть совет; иначе зелёный.
func computeStatus(rec *analyze.Record, advs []analyze.Advice, err error) Status {
	if err != nil || rec == nil || rec.Conn == nil {
		return StatusRed
	}
	if rec.Conn.RSSI <= rssiRed {
		return StatusRed
	}
	if gw := rec.Net.GWOrNil(); gw != nil && gw.Sent > 0 && gw.LossPct >= lossRed {
		return StatusRed
	}
	if rec.Conn.RSSI <= rssiYellow {
		return StatusYellow
	}
	for _, a := range advs {
		if a.Confirmed && a.Level != analyze.LevelInfo {
			return StatusYellow
		}
	}
	return StatusGreen
}

// StatusLine — строка статуса для меню: «Канал 11 · −45 dBm · пинг 13 мс».
func (a *App) StatusLine() string {
	lang := a.Store.Settings().Lang
	s := a.Snapshot()
	switch {
	case s.Scanning && s.Rec == nil:
		return i18n.T(lang, "tray.status.scanning")
	case s.Err != nil && !errors.Is(s.Err, scan.ErrPermission):
		return i18n.T(lang, "tray.status.error", ErrorText(lang, s.Err))
	case s.Rec == nil:
		return i18n.T(lang, "tray.status.none")
	case s.Rec.Conn == nil:
		return i18n.T(lang, "tray.status.disconnected")
	}
	c := s.Rec.Conn
	if ms, ok := PingMS(s.Rec); ok {
		return i18n.T(lang, "tray.status.line", c.Channel, c.RSSI, i18n.T(lang, "tray.ping.ms", ms))
	}
	return i18n.T(lang, "tray.status.line.nop", c.Channel, c.RSSI)
}

// PingMS возвращает средний пинг до роутера (или, если роутер не отвечает, до интернета).
func PingMS(r *analyze.Record) (float64, bool) {
	if r == nil || r.Net == nil {
		return 0, false
	}
	if r.Net.GW.OK() {
		return r.Net.GW.Avg, true
	}
	if in := r.Net.Internet(); in.OK() {
		return in.Avg, true
	}
	return 0, false
}

// ErrorText — понятный текст ошибки сканирования.
func ErrorText(lang string, err error) string {
	switch {
	case errors.Is(err, scan.ErrPermission):
		return i18n.T(lang, PermKey())
	case errors.Is(err, scan.ErrNoAdapter):
		return i18n.T(lang, "err.noadapter")
	case errors.Is(err, scan.ErrUnsupported):
		return i18n.T(lang, "err.unsupported")
	}
	return err.Error()
}

// Hint — подсказка для меню (нет разрешений / урезанный режим), пустая строка — подсказка не нужна.
func (a *App) Hint() string {
	lang := a.Store.Settings().Lang
	s := a.Snapshot()
	if errors.Is(s.Err, scan.ErrPermission) {
		return i18n.T(lang, PermKey())
	}
	if s.Rec != nil && s.Rec.Limited {
		return i18n.T(lang, "warn.limited")
	}
	return ""
}

// RunSpeed запускает тест скорости (только по запросу пользователя).
func (a *App) RunSpeed(ctx context.Context) {
	a.mu.Lock()
	if a.snap.SpeedRun {
		a.mu.Unlock()
		return
	}
	a.snap.SpeedRun, a.snap.SpeedErr = true, ""
	a.mu.Unlock()
	a.changed()

	res := netcheck.SpeedTest(ctx)
	lang := a.Store.Settings().Lang
	a.mu.Lock()
	a.snap.SpeedRun = false
	if res.Err == "" {
		a.snap.Speed = &res
		_ = a.Store.SaveSpeed(res)
	} else {
		a.snap.SpeedErr = res.Err
	}
	a.mu.Unlock()
	a.changed()
	if a.Notify != nil {
		if res.Err == "" {
			a.Notify(i18n.T(lang, "notify.title"), i18n.T(lang, "notify.speed.done", res.DownMbps, res.UpMbps))
		} else {
			a.Notify(i18n.T(lang, "notify.title"), i18n.T(lang, "tray.speed.error", res.Err))
		}
	}
}

// WriteReport формирует отчёт и возвращает путь к HTML-файлу.
func (a *App) WriteReport() (string, error) {
	st := a.Store.Settings()
	hist := a.Store.History()
	advs := a.Snapshot().Advice
	if len(hist) > 0 && advs == nil {
		advs = analyze.Advise(hist, st.Analyze(), hist[len(hist)-1].Time)
	}
	return report.WriteFile(a.Store.Dir(), report.Data{
		Lang: st.Lang, Now: time.Now(), History: hist, Advice: advs, Config: st.Analyze(), Speed: a.Store.Speed(),
	})
}
