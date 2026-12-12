// Package analyze оценивает загрузку каналов Wi-Fi и формирует советы.
// Пакет не зависит от платформы и работает только с данными сканирования.
package analyze

import "time"

// Config — параметры анализа (часть пользовательских настроек).
type Config struct {
	Allowed24 []int   // разрешённые каналы 2,4 ГГц
	Allowed5  []int   // разрешённые каналы 5 ГГц
	Threshold float64 // минимальное улучшение для смены канала, 0.4 = на 40% лучше
	// MinRSSI — соседи слабее этого уровня (dBm) игнорируются.
	MinRSSI int
	// Good5RSSI — уровень сигнала своей сети 5 ГГц, начиная с которого советуем переключиться.
	Good5RSSI int
	// MinScore — абсолютный порог: если помехи на текущем канале ниже, менять нечего.
	MinScore float64
}

// DefaultConfig — значения по умолчанию из ТЗ.
func DefaultConfig() Config {
	return Config{
		Allowed24: []int{1, 6, 11},
		Allowed5:  []int{36, 40, 44, 48, 149, 153, 157, 161},
		Threshold: 0.40,
		MinRSSI:   -85,
		Good5RSSI: -65,
		MinScore:  0.004,
	}
}

const (
	// Pause — пауза после показанного совета (тот же совет не повторяется).
	Pause = 24 * time.Hour
	// WindowScans — сколько последних замеров учитывает защита от ложных срабатываний.
	WindowScans = 4
	// MinConfirm — в скольких замерах окна условие должно выполняться.
	MinConfirm = 3
	// MinHours — сколько разных часов суток должно охватывать окно замеров.
	MinHours = 2

	defaultUtil = 0.3 // загрузка по умолчанию, если роутер не сообщает BSS Load
)
