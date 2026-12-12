package i18n

// catalogs наполняется из catalog_*.go через register в init.
var catalogs = map[string]map[string]string{RU: {}, EN: {}}

func register(lang string, m map[string]string) {
	for k, v := range m {
		catalogs[lang][k] = v
	}
}
