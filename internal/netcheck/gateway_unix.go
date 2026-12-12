//go:build !windows

package netcheck

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// DefaultGateway возвращает IPv4-адрес шлюза по умолчанию.
func DefaultGateway() (string, error) {
	if runtime.GOOS == "linux" {
		return linuxGateway()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// Ключи вывода `route` не локализуются.
	out, err := exec.CommandContext(ctx, "route", "-n", "get", "default").Output()
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "gateway:"); ok {
			if ip := net.ParseIP(strings.TrimSpace(v)); ip != nil && ip.To4() != nil {
				return ip.String(), nil
			}
		}
	}
	return "", errors.New("gateway not found")
}

func linuxGateway() (string, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan() // заголовок
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 3 || fs[1] != "00000000" {
			continue
		}
		var b [4]byte
		var v uint32
		if _, err := fmtSscanHex(fs[2], &v); err != nil {
			continue
		}
		binary.LittleEndian.PutUint32(b[:], v)
		return net.IP(b[:]).String(), nil
	}
	return "", errors.New("gateway not found")
}
