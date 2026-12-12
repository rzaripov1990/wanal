// wanal — приложение в трее / строке меню: сканирует Wi-Fi эфир и даёт советы
// по смене канала, ширины и диапазона. Настройки роутера не меняет.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"time"

	"github.com/rzaripov1990/wanal/internal/app"
	"github.com/rzaripov1990/wanal/internal/i18n"
	"github.com/rzaripov1990/wanal/internal/scan"
	"github.com/rzaripov1990/wanal/internal/store"
	"github.com/rzaripov1990/wanal/internal/tray"
)

// version задаётся при сборке: -ldflags "-X main.version=1.0.0".
var version = "dev"

func init() {
	// Цикл событий macOS (Cocoa) должен работать в главном потоке.
	runtime.LockOSThread()
}

func main() {
	var (
		showVersion = flag.Bool("version", false, "показать версию")
		dir         = flag.String("dir", "", "папка данных (по умолчанию — папка настроек пользователя)")
		once        = flag.Bool("once", false, "диагностика без трея: один замер, советы и отчёт в консоль")
		dumpScan    = flag.Bool("scan", false, "диагностика: вывести результат сканирования эфира в JSON")
		open        = flag.Bool("open", false, "с -once: открыть отчёт в браузере")
		testNotify  = flag.Bool("test-notify", false, "диагностика: показать тестовое системное уведомление")
	)
	flag.Parse()

	if *showVersion {
		fmt.Println("wanal", version)
		return
	}
	if *testNotify {
		err := tray.NotifyErr(i18n.T(i18n.RU, "notify.title"), "Проверка уведомлений: если вы это видите, уведомления работают.")
		fmt.Println("notify error:", err)
		time.Sleep(4 * time.Second)
		return
	}
	if *dumpScan {
		os.Exit(runScan())
	}

	dataDir := *dir
	if dataDir == "" {
		d, err := store.DefaultDir()
		if err != nil {
			fmt.Fprintln(os.Stderr, "папка настроек:", err)
			os.Exit(1)
		}
		dataDir = d
	}
	st, err := store.Open(dataDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "хранилище:", err)
		os.Exit(1)
	}

	if *once {
		os.Exit(runOnce(st, *open))
	}

	closeLog := setupLog(dataDir)
	defer closeLog()

	release, ok := acquireSingleInstance(dataDir)
	if !ok {
		log.Print("уже запущено — второй экземпляр завершается")
		return
	}
	defer release()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		c := make(chan os.Signal, 1)
		signal.Notify(c, os.Interrupt)
		<-c
		cancel()
	}()

	a := app.New(st, scan.New, tray.Notify)
	log.Printf("wanal %s запущен, данные: %s", version, dataDir)
	tray.Run(ctx, cancel, a)
}

func runScan() int {
	s, err := scan.New()
	if err != nil {
		fmt.Fprintln(os.Stderr, "сканер:", err)
		return 1
	}
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := s.Scan(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "скан:", err)
	}
	if res != nil {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	}
	if err != nil {
		return 1
	}
	return 0
}

// runOnce — один полный цикл без трея, удобно для проверки на реальном железе.
func runOnce(st *store.Store, openReport bool) int {
	lang := st.Settings().Lang
	a := app.New(st, scan.New, func(title, body string) { fmt.Printf("[уведомление] %s\n", body) })
	a.ScanOnce(context.Background())
	fmt.Println(a.StatusLine())
	snap := a.Snapshot()
	if snap.Err != nil {
		fmt.Println("ошибка:", app.ErrorText(lang, snap.Err))
	}
	if snap.Rec != nil {
		r := snap.Rec
		own := 0
		for _, b := range r.BSS {
			if b.Own {
				own++
			}
		}
		fmt.Printf("сетей: %d (своих: %d), текущий канал 2,4: %d (ширина %d), 5: %d (ширина %d)\n",
			len(r.BSS), own, r.Cur24, r.Width24, r.Cur5, r.Width5)
		if r.Net != nil {
			for _, s := range []struct {
				n string
				s any
			}{{"роутер", r.Net.GW}, {"1.1.1.1", r.Net.Cloudflare}, {"8.8.8.8", r.Net.Google}} {
				b, _ := json.Marshal(s.s)
				fmt.Printf("пинг %s: %s\n", s.n, b)
			}
		}
	}
	for _, adv := range snap.Advice {
		state := "подтверждён"
		if !adv.Confirmed {
			state = fmt.Sprintf("наблюдение %d/%d", adv.Seen, adv.Of)
		}
		fmt.Printf("\n[%s] %s\n", state, i18n.Render(lang, adv.Title))
		for _, d := range adv.Details {
			fmt.Printf("    • %s\n", i18n.Render(lang, d))
		}
	}
	path, err := a.WriteReport()
	if err != nil {
		fmt.Fprintln(os.Stderr, "отчёт:", err)
		return 1
	}
	fmt.Println("\nотчёт:", path)
	if openReport {
		_ = tray.OpenPath(path)
	}
	if snap.Err != nil {
		return 1
	}
	return 0
}

// setupLog пишет лог в файл (в режиме windowsgui консоли нет). Файл обрезается, если больше 1 МБ.
func setupLog(dir string) func() {
	p := filepath.Join(dir, "wanal.log")
	if fi, err := os.Stat(p); err == nil && fi.Size() > 1<<20 {
		_ = os.Remove(p)
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return func() {}
	}
	log.SetOutput(f)
	return func() { f.Close() }
}
