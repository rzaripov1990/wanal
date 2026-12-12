// Package i18n — тексты интерфейса и советов (ru по умолчанию, en).
package i18n

import (
	"fmt"
	"strings"
)

// Язык интерфейса.
const (
	RU = "ru"
	EN = "en"
)

// Msg — ключ сообщения с аргументами; язык выбирается при показе, а не при создании,
// поэтому советы в истории и отчёте можно показать на любом языке.
// Аргументом может быть другой Msg или []Msg (склеивается через "; ").
type Msg struct {
	Key  string `json:"key"`
	Args []any  `json:"args,omitempty"`
}

// M — короткий конструктор Msg.
func M(key string, args ...any) Msg { return Msg{Key: key, Args: args} }

// Normalize возвращает поддерживаемый код языка (ru по умолчанию).
func Normalize(lang string) string {
	if strings.HasPrefix(strings.ToLower(lang), EN) {
		return EN
	}
	return RU
}

// T возвращает текст по ключу. Если ключа нет в выбранном языке, берётся русский,
// затем сам ключ — чтобы пропажа перевода была заметна, но не ломала интерфейс.
func T(lang, key string, args ...any) string {
	lang = Normalize(lang)
	s, ok := catalogs[lang][key]
	if !ok {
		s, ok = catalogs[RU][key]
		if !ok {
			return key
		}
	}
	if len(args) == 0 {
		return s
	}
	conv := make([]any, len(args))
	for i, a := range args {
		conv[i] = renderArg(lang, a)
	}
	return fmt.Sprintf(s, conv...)
}

// Render показывает Msg на заданном языке.
func Render(lang string, m Msg) string { return T(lang, m.Key, m.Args...) }

func renderArg(lang string, a any) any {
	switch v := a.(type) {
	case Msg:
		return Render(lang, v)
	case []Msg:
		parts := make([]string, len(v))
		for i, m := range v {
			parts[i] = Render(lang, m)
		}
		return strings.Join(parts, "; ")
	}
	return a
}

// Keys возвращает ключи каталога языка (для тестов полноты переводов).
func Keys(lang string) []string {
	var out []string
	for k := range catalogs[Normalize(lang)] {
		out = append(out, k)
	}
	return out
}
