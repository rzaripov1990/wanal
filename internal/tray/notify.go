package tray

import (
	"log"

	"github.com/gen2brain/beeep"
)

func init() { beeep.AppName = "wanal" }

// Notify показывает системное уведомление (toast на Windows, Центр уведомлений на macOS).
// Ошибки пишутся в лог: сбой уведомления не должен мешать работе.
func Notify(title, body string) {
	if err := NotifyErr(title, body); err != nil {
		log.Printf("notify: %v", err)
	}
}

// NotifyErr — как Notify, но возвращает ошибку (для диагностики).
func NotifyErr(title, body string) error {
	return beeep.Notify(title, body, AppIconPNG())
}
