//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"syscall"
)

// acquireSingleInstance берёт эксклюзивную flock-блокировку файла в папке данных.
func acquireSingleInstance(dir string) (func(), bool) {
	f, err := os.OpenFile(filepath.Join(dir, "instance.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return func() {}, true
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, false
	}
	return func() { syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, true
}
