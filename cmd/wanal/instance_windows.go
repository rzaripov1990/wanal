//go:build windows

package main

import (
	"errors"

	"golang.org/x/sys/windows"
)

// acquireSingleInstance захватывает именованный мьютекс сессии; false — приложение уже запущено.
func acquireSingleInstance(string) (func(), bool) {
	name, err := windows.UTF16PtrFromString(`Local\wanalSingleInstance`)
	if err != nil {
		return func() {}, true
	}
	h, err := windows.CreateMutex(nil, false, name)
	if err != nil {
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			if h != 0 {
				windows.CloseHandle(h)
			}
			return nil, false
		}
		return func() {}, true // не смогли проверить — не мешаем запуску
	}
	return func() { windows.CloseHandle(h) }, true
}
