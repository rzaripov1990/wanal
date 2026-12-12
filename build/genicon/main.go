// genicon рисует иконки приложения: go run ./build/genicon -out build/winres
// Создаёт icon.png (256), icon16.png и набор PNG для macOS .iconset.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/rzaripov1990/wanal/internal/tray"
)

func main() {
	out := flag.String("out", "build/winres", "папка для PNG")
	iconset := flag.String("iconset", "", "если задано — записать сюда набор для iconutil (icon_16x16.png …)")
	flag.Parse()

	write := func(dir, name string, size int) {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), tray.RenderPNG(size), 0o644); err != nil {
			fatal(err)
		}
	}
	write(*out, "icon.png", 256)
	write(*out, "icon16.png", 16)
	if *iconset != "" {
		for _, s := range []int{16, 32, 128, 256, 512} {
			write(*iconset, fmt.Sprintf("icon_%dx%d.png", s, s), s)
			write(*iconset, fmt.Sprintf("icon_%dx%d@2x.png", s, s), s*2)
		}
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
