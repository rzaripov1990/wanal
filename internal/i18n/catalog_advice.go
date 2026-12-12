package i18n

func init() {
	register(RU, map[string]string{
		"advice.channel24":    "Смените канал 2,4 ГГц с %d на %d — там на %d%% меньше помех",
		"advice.channel5":     "Смените канал 5 ГГц с %d на %d — там на %d%% меньше помех",
		"advice.switch5":      "Вы подключены к 2,4 ГГц, а рядом ваша сеть 5 ГГц «%s» с хорошим сигналом (%d dBm) — переключитесь",
		"advice.width24":      "Ширина 40 МГц на 2,4 ГГц в плотном эфире — поставьте 20 МГц",
		"advice.singleband":   "Ваш роутер работает только на 2,4 ГГц — подумайте о двухдиапазонном роутере",
		"advice.singleband.n": "Ваш роутер работает только на 2,4 ГГц и только по 802.11n — подумайте о двухдиапазонном роутере",
		"advice.pingwifi":     "Пинг до роутера скачет (макс. %.0f мс, потери %.0f%%) — проблема в Wi-Fi, а не у провайдера",
		"advice.pingisp":      "До роутера всё ровно (макс. %.0f мс), всплески дальше (макс. %.0f мс, потери %.0f%%) — вероятно, провайдер",
		"advice.sec.open":     "Сеть «%s» открыта: трафик не шифруется. Включите WPA2 или WPA3",
		"advice.sec.wep":      "Сеть «%s» защищена WEP, который взламывается за минуты. Включите WPA2 или WPA3",
		"advice.sec.wpa1":     "Сеть «%s» использует устаревшую защиту (WPA1/TKIP). Переключите роутер на WPA2-AES или WPA3",
		"advice.sec.wps":      "Сеть «%s» объявляет WPS. Если вы им не пользуетесь, отключите WPS в роутере",
		"advice.info5same":    "Канал 5 ГГц: все разрешённые каналы лежат в одном блоке %d МГц с вашим — разница несущественна, менять не нужно",

		"detail.interferers": "На канале %d мешают: %s",
		"detail.list":        "%s",
		"detail.none":        "заметных помех нет",
		"detail.dfs":         "Канал %d — DFS: возможна задержка запуска и переключения при радарах",
		"detail.progress":    "Подтверждено в %d из %d последних замеров (разных часов суток: %d)",
		"detail.switch5":     "Сигнал 2,4 ГГц сейчас %d dBm, 5 ГГц — %d dBm. 5 ГГц быстрее и обычно менее перегружен",
		"detail.width24":     "На пересекающихся с каналом %[2]d каналах видно %[1]d чужих сетей; 40 МГц занимают два из трёх непересекающихся каналов",
		"detail.singleband":  "Сеть вашего роутера на 5 ГГц не обнаружена. Если роутер двухдиапазонный, проверьте, что 5 ГГц включён (у него может быть другой MAC-адрес)",
		"detail.ping":        "%s: среднее %.0f мс, макс. %.0f мс, джиттер %.0f мс, потери %.0f%%",

		"nbr":          "«%s» (канал %d, %d dBm, %s)",
		"ssid.hidden":  "скрытая сеть",
		"load.pct":     "загрузка %d%%",
		"load.unknown": "загрузка неизвестна",
	})
	register(EN, map[string]string{
		"advice.channel24":    "Change the 2.4 GHz channel from %d to %d — %d%% less interference there",
		"advice.channel5":     "Change the 5 GHz channel from %d to %d — %d%% less interference there",
		"advice.switch5":      "You are on 2.4 GHz, but your own 5 GHz network \"%s\" is nearby with a good signal (%d dBm) — switch to it",
		"advice.width24":      "40 MHz width on 2.4 GHz in a crowded band — set 20 MHz",
		"advice.singleband":   "Your router works on 2.4 GHz only — consider a dual-band router",
		"advice.singleband.n": "Your router works on 2.4 GHz only and 802.11n only — consider a dual-band router",
		"advice.pingwifi":     "Ping to the router jumps (max %.0f ms, loss %.0f%%) — the problem is Wi-Fi, not your ISP",
		"advice.pingisp":      "The router is steady (max %.0f ms), spikes are further out (max %.0f ms, loss %.0f%%) — probably the ISP",
		"advice.sec.open":     "Network \"%s\" is open: traffic is not encrypted. Enable WPA2 or WPA3",
		"advice.sec.wep":      "Network \"%s\" uses WEP, which is cracked in minutes. Enable WPA2 or WPA3",
		"advice.sec.wpa1":     "Network \"%s\" uses outdated security (WPA1/TKIP). Switch the router to WPA2-AES or WPA3",
		"advice.sec.wps":      "Network \"%s\" advertises WPS. Disable WPS on the router if you do not use it",
		"advice.info5same":    "5 GHz channel: all allowed channels are in the same %d MHz block as yours — the difference is negligible, no change needed",

		"detail.interferers": "Interference on channel %d: %s",
		"detail.list":        "%s",
		"detail.none":        "no noticeable interference",
		"detail.dfs":         "Channel %d is DFS: start-up and switching may be delayed by radar detection",
		"detail.progress":    "Confirmed in %d of the last %d scans (distinct hours of day: %d)",
		"detail.switch5":     "2.4 GHz signal now %d dBm, 5 GHz %d dBm. 5 GHz is faster and usually less crowded",
		"detail.width24":     "%[1]d foreign networks are visible on channels overlapping channel %[2]d; 40 MHz takes two of the three non-overlapping channels",
		"detail.singleband":  "Your router's 5 GHz network was not found. If the router is dual-band, check that 5 GHz is enabled (it may use a different MAC address)",
		"detail.ping":        "%s: avg %.0f ms, max %.0f ms, jitter %.0f ms, loss %.0f%%",

		"nbr":          "\"%s\" (channel %d, %d dBm, %s)",
		"ssid.hidden":  "hidden network",
		"load.pct":     "load %d%%",
		"load.unknown": "load unknown",
	})
}
