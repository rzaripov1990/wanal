// Package tray — значок в системном трее / строке меню, меню, уведомления и автозапуск.
package tray

import (
	"context"
	"fmt"
	"log"
	"slices"
	"sync"
	"unicode/utf8"

	"fyne.io/systray"

	"github.com/rzaripov1990/wanal/internal/analyze"
	"github.com/rzaripov1990/wanal/internal/app"
	"github.com/rzaripov1990/wanal/internal/i18n"
	"github.com/rzaripov1990/wanal/internal/scan"
	"github.com/rzaripov1990/wanal/internal/store"
)

const (
	maxAdviceSlots = 3
	maxMenuText    = 90
)

var (
	intervals  = []int{10, 15, 30, 60, 120, 240}
	thresholds = []int{20, 30, 40, 50, 60}
)

// UI — меню трея поверх app.App.
type UI struct {
	app *app.App
	ctx context.Context

	refresh chan struct{}

	mu      sync.Mutex
	lastSt  app.Status
	hintTxt string

	status    *systray.MenuItem
	hint      *systray.MenuItem
	advHeader *systray.MenuItem
	advSlots  [maxAdviceSlots]*systray.MenuItem
	scanItem  *systray.MenuItem
	speedItem *systray.MenuItem
	speedRes  *systray.MenuItem
	reportIt  *systray.MenuItem
	quitItem  *systray.MenuItem

	settings   *systray.MenuItem
	intervalMI *systray.MenuItem
	intervalIt map[int]*systray.MenuItem
	a24MI      *systray.MenuItem
	a24It      map[int]*systray.MenuItem
	a5MI       *systray.MenuItem
	a5It       map[int]*systray.MenuItem
	thrMI      *systray.MenuItem
	thrIt      map[int]*systray.MenuItem
	autostart  *systray.MenuItem
	langMI     *systray.MenuItem
	langIt     map[string]*systray.MenuItem
	folder     *systray.MenuItem
}

// Run блокирует выполнение и работает, пока пользователь не выберет «Выход».
// На macOS должен вызываться из главного потока (см. runtime.LockOSThread в main).
func Run(ctx context.Context, cancel context.CancelFunc, a *app.App) {
	u := &UI{app: a, ctx: ctx, refresh: make(chan struct{}, 1)}
	a.OnChange = u.requestRefresh
	systray.Run(u.onReady, func() { cancel() })
}

func (u *UI) requestRefresh() {
	select {
	case u.refresh <- struct{}{}:
	default:
	}
}

func (u *UI) lang() string { return u.app.Store.Settings().Lang }

func (u *UI) t(key string, args ...any) string { return i18n.T(u.lang(), key, args...) }

func (u *UI) onReady() {
	systray.SetIcon(StatusIcon(app.StatusUnknown))
	systray.SetTooltip(u.t("tray.tooltip"))
	scan.PrepareAccess() // macOS: запрос доступа к геолокации; на Windows — ничего

	u.status = systray.AddMenuItem("", "")
	u.status.Disable()
	u.hint = systray.AddMenuItem("", "")
	u.hint.Hide()
	systray.AddSeparator()
	u.advHeader = systray.AddMenuItem("", "")
	u.advHeader.Disable()
	for i := range u.advSlots {
		u.advSlots[i] = systray.AddMenuItem("", "")
		u.advSlots[i].Hide()
	}
	systray.AddSeparator()
	u.scanItem = systray.AddMenuItem("", "")
	u.speedItem = systray.AddMenuItem("", "")
	u.speedRes = systray.AddMenuItem("", "")
	u.speedRes.Disable()
	u.speedRes.Hide()
	u.reportIt = systray.AddMenuItem("", "")
	systray.AddSeparator()
	u.buildSettings()
	systray.AddSeparator()
	u.quitItem = systray.AddMenuItem("", "")

	u.relabel()
	u.update()

	go u.loop()
	go click(u.scanItem, func() { u.app.Trigger() })
	go click(u.speedItem, func() { go u.app.RunSpeed(u.ctx) })
	go click(u.reportIt, u.openReport)
	go click(u.hint, func() {
		u.mu.Lock()
		txt := u.hintTxt
		u.mu.Unlock()
		if txt != "" {
			Notify(u.t("notify.title"), txt)
		}
	})
	go click(u.quitItem, func() { systray.Quit() })
	for _, it := range u.advSlots {
		go click(it, u.openReport)
	}

	go u.app.Run(u.ctx)
}

func click(it *systray.MenuItem, fn func()) {
	for range it.ClickedCh {
		fn()
	}
}

func (u *UI) loop() {
	for range u.refresh {
		u.update()
	}
}

func (u *UI) openReport() {
	path, err := u.app.WriteReport()
	if err != nil {
		log.Printf("report: %v", err)
		return
	}
	if err := OpenPath(path); err != nil {
		log.Printf("open report: %v", err)
	}
}

func (u *UI) buildSettings() {
	st := u.app.Store.Settings()
	u.settings = systray.AddMenuItem("", "")

	u.intervalMI = u.settings.AddSubMenuItem("", "")
	u.intervalIt = map[int]*systray.MenuItem{}
	for _, m := range intervals {
		it := u.intervalMI.AddSubMenuItemCheckbox(intervalLabel(u.lang(), m), "", st.ScanIntervalMin == m)
		u.intervalIt[m] = it
		go click(it, func() { u.setSetting(func(s *store.Settings) { s.ScanIntervalMin = m }); u.app.Trigger() })
	}

	u.a24MI = u.settings.AddSubMenuItem("", "")
	u.a24It = map[int]*systray.MenuItem{}
	for _, ch := range analyze.Channels24 {
		it := u.a24MI.AddSubMenuItemCheckbox(fmt.Sprint(ch), "", slices.Contains(st.Allowed24, ch))
		u.a24It[ch] = it
		go click(it, func() { u.toggleChannel(ch, false) })
	}

	u.a5MI = u.settings.AddSubMenuItem("", "")
	u.a5It = map[int]*systray.MenuItem{}
	for _, ch := range analyze.Channels5 {
		it := u.a5MI.AddSubMenuItemCheckbox(u.channel5Label(ch), "", slices.Contains(st.Allowed5, ch))
		u.a5It[ch] = it
		go click(it, func() { u.toggleChannel(ch, true) })
	}

	u.thrMI = u.settings.AddSubMenuItem("", "")
	u.thrIt = map[int]*systray.MenuItem{}
	for _, p := range thresholds {
		it := u.thrMI.AddSubMenuItemCheckbox(i18n.T(u.lang(), "tray.threshold.pct", p), "", int(st.Threshold*100+0.5) == p)
		u.thrIt[p] = it
		go click(it, func() { u.setSetting(func(s *store.Settings) { s.Threshold = float64(p) / 100 }) })
	}

	u.autostart = u.settings.AddSubMenuItemCheckbox("", "", AutostartEnabled())
	go click(u.autostart, func() {
		want := !u.autostart.Checked()
		if err := SetAutostart(want); err != nil {
			log.Printf("autostart: %v", err)
			return
		}
		u.setSetting(func(s *store.Settings) { s.Autostart = want })
	})

	u.langMI = u.settings.AddSubMenuItem("", "")
	u.langIt = map[string]*systray.MenuItem{}
	for _, l := range []string{i18n.RU, i18n.EN} {
		it := u.langMI.AddSubMenuItemCheckbox(i18n.T(l, "tray.lang."+l), "", st.Lang == l)
		u.langIt[l] = it
		go click(it, func() { u.setSetting(func(s *store.Settings) { s.Lang = l }) })
	}

	u.folder = u.settings.AddSubMenuItem("", "")
	go click(u.folder, func() { _ = OpenPath(u.app.Store.Dir()) })
}

func (u *UI) channel5Label(ch int) string {
	if analyze.IsDFS(ch) {
		return u.t("tray.allowed.dfs", ch)
	}
	return fmt.Sprint(ch)
}

func intervalLabel(lang string, minutes int) string {
	if minutes >= 60 && minutes%60 == 0 {
		return i18n.T(lang, "tray.interval.hour", minutes/60)
	}
	return i18n.T(lang, "tray.interval.min", minutes)
}

func (u *UI) toggleChannel(ch int, is5 bool) {
	u.setSetting(func(s *store.Settings) {
		list := &s.Allowed24
		if is5 {
			list = &s.Allowed5
		}
		if i := slices.Index(*list, ch); i >= 0 {
			if len(*list) > 1 { // хотя бы один канал должен остаться
				*list = slices.Delete(slices.Clone(*list), i, i+1)
			}
		} else {
			*list = append(slices.Clone(*list), ch)
		}
	})
}

func (u *UI) setSetting(fn func(*store.Settings)) {
	if err := u.app.Store.UpdateSettings(fn); err != nil {
		log.Printf("settings: %v", err)
	}
	u.relabel()
	u.update()
}

// relabel обновляет подписи и отметки меню (язык, значения настроек).
func (u *UI) relabel() {
	st := u.app.Store.Settings()
	u.scanItem.SetTitle(u.t("tray.scan"))
	u.speedItem.SetTitle(u.t("tray.speed"))
	u.reportIt.SetTitle(u.t("tray.report"))
	u.quitItem.SetTitle(u.t("tray.quit"))
	u.settings.SetTitle(u.t("tray.settings"))
	u.intervalMI.SetTitle(u.t("tray.interval"))
	u.a24MI.SetTitle(u.t("tray.allowed24"))
	u.a5MI.SetTitle(u.t("tray.allowed5"))
	u.thrMI.SetTitle(u.t("tray.threshold"))
	u.autostart.SetTitle(u.t("tray.autostart"))
	u.langMI.SetTitle(u.t("tray.language"))
	u.folder.SetTitle(u.t("tray.open.folder"))
	u.advHeader.SetTitle(u.t("tray.advice.header"))
	systray.SetTooltip(u.t("tray.tooltip"))

	setCheck := func(it *systray.MenuItem, on bool) {
		if on {
			it.Check()
		} else {
			it.Uncheck()
		}
	}
	for m, it := range u.intervalIt {
		it.SetTitle(intervalLabel(st.Lang, m))
		setCheck(it, st.ScanIntervalMin == m)
	}
	for ch, it := range u.a24It {
		setCheck(it, slices.Contains(st.Allowed24, ch))
	}
	for ch, it := range u.a5It {
		it.SetTitle(u.channel5Label(ch))
		setCheck(it, slices.Contains(st.Allowed5, ch))
	}
	for p, it := range u.thrIt {
		it.SetTitle(i18n.T(st.Lang, "tray.threshold.pct", p))
		setCheck(it, int(st.Threshold*100+0.5) == p)
	}
	for l, it := range u.langIt {
		setCheck(it, st.Lang == l)
	}
	setCheck(u.autostart, st.Autostart && AutostartEnabled())
}

// update перерисовывает динамическую часть: иконку, статус, советы, подсказку, скорость.
func (u *UI) update() {
	snap := u.app.Snapshot()
	line := u.app.StatusLine()
	u.status.SetTitle(line)
	systray.SetTooltip(line)

	u.mu.Lock()
	if snap.Status != u.lastSt || u.lastSt == 0 {
		u.lastSt = snap.Status
		systray.SetIcon(StatusIcon(snap.Status))
	}
	u.mu.Unlock()

	if h := u.app.Hint(); h != "" {
		u.mu.Lock()
		u.hintTxt = h
		u.mu.Unlock()
		u.hint.SetTitle("⚠ " + truncate(h, maxMenuText))
		u.hint.SetTooltip(h)
		u.hint.Show()
	} else {
		u.hint.Hide()
	}

	lang := u.lang()
	n := 0
	for _, a := range snap.Advice {
		if !a.Confirmed {
			continue // наблюдения без подтверждения — только в отчёте
		}
		if n >= maxAdviceSlots {
			break
		}
		it := u.advSlots[n]
		it.SetTitle("• " + truncate(i18n.Render(lang, a.Title), maxMenuText))
		it.SetTooltip(app.AdviceText(lang, a, 3))
		it.Show()
		n++
	}
	for i := n; i < maxAdviceSlots; i++ {
		u.advSlots[i].Hide()
	}
	if n == 0 {
		u.advHeader.SetTitle(u.t("tray.advice.none"))
	} else {
		u.advHeader.SetTitle(u.t("tray.advice.header"))
	}

	switch {
	case snap.SpeedRun:
		u.speedItem.Disable()
		u.speedItem.SetTitle(u.t("tray.speed.running"))
	default:
		u.speedItem.Enable()
		u.speedItem.SetTitle(u.t("tray.speed"))
	}
	switch {
	case snap.SpeedErr != "":
		u.speedRes.SetTitle(truncate(u.t("tray.speed.error", snap.SpeedErr), maxMenuText))
		u.speedRes.Show()
	case snap.Speed != nil:
		u.speedRes.SetTitle(u.t("tray.speed.result", snap.Speed.DownMbps, snap.Speed.UpMbps))
		u.speedRes.Show()
	}
	if snap.Scanning {
		u.scanItem.Disable()
	} else {
		u.scanItem.Enable()
	}
}

func truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}
