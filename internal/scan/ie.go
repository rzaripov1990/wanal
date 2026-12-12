package scan

import "encoding/binary"

// Идентификаторы Information Elements (IEEE 802.11).
const (
	ieSSID      = 0
	ieDSParams  = 3
	ieBSSLoad   = 11
	ieRSN       = 48
	ieHTCap     = 45
	ieHTOp      = 61
	ieVHTCap    = 191
	ieVHTOp     = 192
	ieVendor    = 221
	ieExtension = 255

	extHECap  = 35
	extHEOp   = 36
	extEHTCap = 108
)

// CipherInfo — разобранный набор шифров из RSN или WPA IE.
type CipherInfo struct {
	GroupTKIP    bool
	PairwiseTKIP bool
	PairwiseCCMP bool
	AKMPSK       bool
	AKMSAE       bool
	AKM8021X     bool
	AKMOWE       bool
}

// IEInfo — результат разбора Information Elements одной BSS.
type IEInfo struct {
	SSID    string
	HasSSID bool

	DSChannel int

	HasLoad  bool
	Stations int
	Util     float64 // 0..1

	HTCap       bool
	HTOp        bool
	HTPrimary   int
	HTSecondary int  // 0 — нет, 1 — выше, 3 — ниже
	HTWidth40   bool // STA channel width: допускается >20 МГц

	VHTCap   bool
	VHTOp    bool
	VHTWidth int // 0: 20/40, 1: 80, 2: 160, 3: 80+80
	VHTSeg0  int
	VHTSeg1  int

	HECap bool
	HEOp  bool
	// 6 ГГц Operation Information из HE Operation.
	HE6        bool
	HE6Primary int
	HE6Width   int // 0:20 1:40 2:80 3:160
	HE6Seg0    int
	HE6Seg1    int

	EHTCap bool

	RSN *CipherInfo
	WPA *CipherInfo
	WPS bool
}

// ParseIEs разбирает последовательность IE. Усечённые данные не приводят к панике:
// разбор просто останавливается на первом битом элементе.
func ParseIEs(b []byte) IEInfo {
	var ie IEInfo
	for len(b) >= 2 {
		id, l := int(b[0]), int(b[1])
		if 2+l > len(b) {
			break
		}
		body := b[2 : 2+l]
		b = b[2+l:]
		switch id {
		case ieSSID:
			ie.HasSSID = true
			ie.SSID = string(body)
		case ieDSParams:
			if l >= 1 {
				ie.DSChannel = int(body[0])
			}
		case ieBSSLoad:
			if l >= 3 {
				ie.HasLoad = true
				ie.Stations = int(binary.LittleEndian.Uint16(body[0:2]))
				ie.Util = float64(body[2]) / 255
			}
		case ieHTCap:
			ie.HTCap = true
		case ieHTOp:
			if l >= 2 {
				ie.HTOp = true
				ie.HTPrimary = int(body[0])
				ie.HTSecondary = int(body[1] & 0x03)
				ie.HTWidth40 = body[1]&0x04 != 0
			}
		case ieVHTCap:
			ie.VHTCap = true
		case ieVHTOp:
			if l >= 3 {
				ie.VHTOp = true
				ie.VHTWidth, ie.VHTSeg0, ie.VHTSeg1 = int(body[0]), int(body[1]), int(body[2])
			}
		case ieRSN:
			ie.RSN = parseRSN(body, false)
		case ieVendor:
			parseVendor(&ie, body)
		case ieExtension:
			if l < 1 {
				continue
			}
			switch int(body[0]) {
			case extHECap:
				ie.HECap = true
			case extEHTCap:
				ie.EHTCap = true
			case extHEOp:
				parseHEOp(&ie, body[1:])
			}
		}
	}
	return ie
}

// parseHEOp разбирает HE Operation (после Extension ID).
// Формат: HE Operation Parameters (3) | BSS Color Info (1) | Basic HE-MCS (2) |
// [VHT Operation Info (3)] [Co-Hosted BSS (1)] [6 GHz Operation Info (5)].
func parseHEOp(ie *IEInfo, b []byte) {
	if len(b) < 6 {
		return
	}
	ie.HEOp = true
	params := uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16
	b = b[6:]
	if params&(1<<14) != 0 { // VHT Operation Information присутствует
		if len(b) < 3 {
			return
		}
		if !ie.VHTOp {
			ie.VHTOp = true
			ie.VHTWidth, ie.VHTSeg0, ie.VHTSeg1 = int(b[0]), int(b[1]), int(b[2])
		}
		b = b[3:]
	}
	if params&(1<<15) != 0 { // Co-Hosted BSS
		if len(b) < 1 {
			return
		}
		b = b[1:]
	}
	if params&(1<<17) != 0 { // 6 GHz Operation Information
		if len(b) < 4 {
			return
		}
		ie.HE6 = true
		ie.HE6Primary = int(b[0])
		ie.HE6Width = int(b[1] & 0x03)
		ie.HE6Seg0, ie.HE6Seg1 = int(b[2]), int(b[3])
	}
}

func parseVendor(ie *IEInfo, b []byte) {
	if len(b) < 4 {
		return
	}
	if b[0] != 0x00 || b[1] != 0x50 || b[2] != 0xf2 {
		return
	}
	switch b[3] {
	case 1: // WPA
		ie.WPA = parseRSN(b[4:], true)
	case 4: // WPS
		ie.WPS = true
	}
}

// parseRSN разбирает RSN IE (и WPA vendor IE после OUI+type: структура та же, но без поля Capabilities-обязательности).
func parseRSN(b []byte, wpa bool) *CipherInfo {
	ci := &CipherInfo{}
	if len(b) < 2 {
		return ci
	}
	b = b[2:] // версия
	suiteType := func(s []byte) (oui [3]byte, t byte) {
		copy(oui[:], s[:3])
		return oui, s[3]
	}
	rsnOUI := [3]byte{0x00, 0x0f, 0xac}
	wpaOUI := [3]byte{0x00, 0x50, 0xf2}
	isOUI := func(o [3]byte) bool {
		if wpa {
			return o == wpaOUI
		}
		return o == rsnOUI
	}
	if len(b) < 4 {
		return ci
	}
	if o, t := suiteType(b); isOUI(o) && t == 2 {
		ci.GroupTKIP = true
	}
	b = b[4:]
	if len(b) < 2 {
		return ci
	}
	n := int(binary.LittleEndian.Uint16(b))
	b = b[2:]
	for i := 0; i < n && len(b) >= 4; i++ {
		if o, t := suiteType(b); isOUI(o) {
			switch t {
			case 2:
				ci.PairwiseTKIP = true
			case 4:
				ci.PairwiseCCMP = true
			}
		}
		b = b[4:]
	}
	if len(b) < 2 {
		return ci
	}
	n = int(binary.LittleEndian.Uint16(b))
	b = b[2:]
	for i := 0; i < n && len(b) >= 4; i++ {
		if o, t := suiteType(b); isOUI(o) {
			switch t {
			case 1, 3, 5:
				ci.AKM8021X = true
			case 2, 4, 6:
				ci.AKMPSK = true
			case 8, 9:
				ci.AKMSAE = true
			case 18:
				ci.AKMOWE = true
			}
		}
		b = b[4:]
	}
	return ci
}

// Apply переносит разобранные IE в BSS: ширина, центр полосы, PHY, BSS Load, защита.
// Поля Band, Channel и FreqMHz должны быть уже заполнены ОС; при отсутствии канал берётся из IE.
// privacy — бит Privacy из Capability Information (или «сеть не открытая» на macOS).
func (ie IEInfo) Apply(b *BSS, privacy bool) {
	if b.Channel == 0 {
		switch {
		case ie.HE6 && ie.HE6Primary != 0:
			b.Channel = ie.HE6Primary
		case ie.HTOp && ie.HTPrimary != 0:
			b.Channel = ie.HTPrimary
		case ie.DSChannel != 0:
			b.Channel = ie.DSChannel
		}
		if b.Band != BandUnknown && b.FreqMHz == 0 {
			b.FreqMHz = ChannelToFreq(b.Band, b.Channel)
		}
	}
	if b.SSID == "" && ie.HasSSID {
		b.SSID = ie.SSID
	}
	b.Width, b.CenterMHz = ie.widthAndCenter(b.Band, b.FreqMHz)
	b.PHY = ie.phy(b.Band)
	if ie.HasLoad {
		b.HasLoad = true
		b.Stations = ie.Stations
		b.Util = ie.Util
	}
	b.WPS = ie.WPS
	b.Security, b.TKIP = ie.security(privacy)
}

func (ie IEInfo) phy(b Band) string {
	switch {
	case ie.EHTCap:
		return "be"
	case ie.HECap || ie.HEOp:
		return "ax"
	case ie.VHTCap || ie.VHTOp:
		return "ac"
	case ie.HTCap || ie.HTOp:
		return "n"
	case b == Band24:
		return "b/g"
	}
	return "a"
}

// widthAndCenter определяет ширину канала и центральную частоту занимаемой полосы.
func (ie IEInfo) widthAndCenter(band Band, primaryFreq int) (width, centerMHz int) {
	width, centerMHz = 20, primaryFreq
	chFreq := func(ch int) int { return ChannelToFreq(band, ch) }
	switch band {
	case Band24:
		if ie.HTOp && ie.HTWidth40 {
			switch ie.HTSecondary {
			case 1:
				return 40, primaryFreq + 10
			case 3:
				return 40, primaryFreq - 10
			}
		}
	case Band5:
		if ie.VHTOp {
			switch ie.VHTWidth {
			case 1:
				if ie.VHTSeg1 != 0 && abs(ie.VHTSeg1-ie.VHTSeg0) == 8 {
					return 160, chFreq(ie.VHTSeg1)
				}
				if ie.VHTSeg0 != 0 {
					return 80, chFreq(ie.VHTSeg0)
				}
			case 2:
				if ie.VHTSeg0 != 0 {
					return 160, chFreq(ie.VHTSeg0)
				}
			case 3: // 80+80: учитываем основной сегмент
				if ie.VHTSeg0 != 0 {
					return 80, chFreq(ie.VHTSeg0)
				}
			}
		}
		if ie.HTOp && ie.HTWidth40 {
			switch ie.HTSecondary {
			case 1:
				return 40, primaryFreq + 10
			case 3:
				return 40, primaryFreq - 10
			}
		}
	case Band6:
		if ie.HE6 {
			w := [...]int{20, 40, 80, 160}[ie.HE6Width&3]
			c := ie.HE6Seg0
			if w == 160 && ie.HE6Seg1 != 0 {
				c = ie.HE6Seg1
			}
			if w > 20 && c != 0 {
				return w, chFreq(c)
			}
		}
	}
	return width, centerMHz
}

func (ie IEInfo) security(privacy bool) (Security, bool) {
	tkip := false
	for _, c := range []*CipherInfo{ie.RSN, ie.WPA} {
		if c != nil && (c.GroupTKIP || c.PairwiseTKIP) {
			tkip = true
		}
	}
	switch {
	case ie.RSN != nil:
		c := ie.RSN
		if c.AKMOWE && !c.AKMPSK && !c.AKMSAE && !c.AKM8021X {
			return SecWPA3, false // Enhanced Open (OWE): трафик шифруется, открытой не считаем
		}
		if c.AKMSAE && !c.AKMPSK && !c.AKM8021X {
			return SecWPA3, tkip
		}
		return SecWPA2, tkip
	case ie.WPA != nil:
		return SecWPA, tkip
	case privacy:
		return SecWEP, false
	}
	return SecOpen, false
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
