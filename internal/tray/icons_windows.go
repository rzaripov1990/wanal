//go:build windows

package tray

import "encoding/binary"

// platformIcon оборачивает PNG в контейнер ICO (Vista+ принимает PNG внутри ICO) — трей Windows ждёт .ico.
func platformIcon(p []byte) []byte {
	out := make([]byte, 22, 22+len(p))
	binary.LittleEndian.PutUint16(out[2:], 1)   // type = icon
	binary.LittleEndian.PutUint16(out[4:], 1)   // один образ
	out[6], out[7] = iconSize, iconSize         // ширина и высота в пикселях
	binary.LittleEndian.PutUint16(out[10:], 1)  // planes
	binary.LittleEndian.PutUint16(out[12:], 32) // bpp
	binary.LittleEndian.PutUint32(out[14:], uint32(len(p)))
	binary.LittleEndian.PutUint32(out[18:], 22)
	return append(out, p...)
}
