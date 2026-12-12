package tray

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"math"
	"sync"

	"github.com/rzaripov1990/wanal/internal/app"
)

const iconSize = 64

var (
	iconOnce  sync.Once
	iconCache map[app.Status][]byte
	appPNG    []byte
)

var statusColors = map[app.Status]color.RGBA{
	app.StatusUnknown: {0x8a, 0x93, 0xa3, 0xff},
	app.StatusGreen:   {0x2e, 0xb8, 0x5c, 0xff},
	app.StatusYellow:  {0xf2, 0xb1, 0x1d, 0xff},
	app.StatusRed:     {0xe0, 0x48, 0x48, 0xff},
}

func buildIcons() {
	iconCache = map[app.Status][]byte{}
	for st, c := range statusColors {
		p := renderIcon(c, iconSize)
		iconCache[st] = platformIcon(p)
		if st == app.StatusGreen {
			appPNG = p
		}
	}
}

// StatusIcon возвращает иконку трея для статуса в формате, который ждёт ОС (ICO на Windows, PNG иначе).
func StatusIcon(s app.Status) []byte {
	iconOnce.Do(buildIcons)
	return iconCache[s]
}

// AppIconPNG — PNG для уведомлений.
func AppIconPNG() []byte {
	iconOnce.Do(buildIcons)
	return appPNG
}

// RenderPNG рисует иконку приложения (зелёный круг со значком Wi-Fi) заданного размера в пикселях.
// Используется генератором ресурсов сборки (build/genicon).
func RenderPNG(size int) []byte { return renderIcon(statusColors[app.StatusGreen], size) }

// renderIcon рисует цветной круг со значком Wi-Fi (точка и три дуги) с суперсэмплингом 4×.
func renderIcon(bg color.RGBA, size int) []byte {
	const ss = 4
	n := size * ss
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	cx, cy := float64(n)/2, float64(n)*0.70
	r := float64(n) / 2
	for y := range size {
		for x := range size {
			var rr, gg, bb, aa float64
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					px, py := float64(x*ss+sx)+0.5, float64(y*ss+sy)+0.5
					c, a := shade(px, py, r, cx, cy, bg)
					rr += float64(c.R) * a
					gg += float64(c.G) * a
					bb += float64(c.B) * a
					aa += a
				}
			}
			if aa == 0 {
				continue
			}
			total := float64(ss * ss)
			img.SetNRGBA(x, y, color.NRGBA{uint8(rr / aa), uint8(gg / aa), uint8(bb / aa), uint8(aa / total * 255)})
		}
	}
	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}

// shade возвращает цвет и непрозрачность точки (px,py) в системе координат суперсэмплинга.
func shade(px, py, r, cx, cy float64, bg color.RGBA) (color.RGBA, float64) {
	half := r
	if math.Hypot(px-half, py-half) > half-1 {
		return bg, 0
	}
	white := color.RGBA{255, 255, 255, 255}
	dx, dy := px-cx, py-cy
	d := math.Hypot(dx, dy)
	unit := r / 32
	if d <= 5*unit {
		return white, 1
	}
	// Дуги в верхнем секторе ±45°.
	ang := math.Atan2(-dy, dx) // вверх — положительный
	if ang > math.Pi/4 && ang < 3*math.Pi/4 {
		for _, rad := range []float64{13 * unit, 21 * unit, 29 * unit} {
			if math.Abs(d-rad) <= 2.6*unit {
				return white, 1
			}
		}
	}
	return bg, 1
}
