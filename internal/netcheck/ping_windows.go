//go:build windows

package netcheck

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// На Windows ICMP без прав администратора доступен через iphlpapi!IcmpSendEcho
// (raw-сокеты, которые использует pro-bing в привилегированном режиме, требуют админа).
var (
	iphlpapi            = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile  = iphlpapi.NewProc("IcmpCreateFile")
	procIcmpCloseHandle = iphlpapi.NewProc("IcmpCloseHandle")
	procIcmpSendEcho    = iphlpapi.NewProc("IcmpSendEcho")
)

func icmpPing(ctx context.Context, host string, count int, interval, timeout time.Duration) ([]time.Duration, int, error) {
	ip := net.ParseIP(host)
	if ip == nil {
		ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
		if err != nil || len(ips) == 0 {
			return nil, 0, fmt.Errorf("resolve %s: %w", host, err)
		}
		ip = ips[0]
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return nil, 0, errors.New("icmp: only IPv4 supported")
	}
	h, _, err := procIcmpCreateFile.Call()
	if h == 0 || h == ^uintptr(0) {
		return nil, 0, fmt.Errorf("IcmpCreateFile: %w", err)
	}
	defer procIcmpCloseHandle.Call(h)

	addr := *(*uint32)(unsafe.Pointer(&ip4[0])) // in_addr: байты в сетевом порядке
	payload := []byte("wanal-ping-payload-32byte")
	reply := make([]byte, 256)

	var rtts []time.Duration
	sent := 0
	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			break
		}
		sent++
		t0 := time.Now()
		n, _, _ := procIcmpSendEcho.Call(h, uintptr(addr), uintptr(unsafe.Pointer(&payload[0])), uintptr(len(payload)),
			0, uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), uintptr(timeout/time.Millisecond))
		rtt := time.Since(t0)
		// ICMP_ECHO_REPLY: +0 Address, +4 Status (0 = IP_SUCCESS), +8 RoundTripTime (мс).
		if n > 0 && *(*uint32)(unsafe.Pointer(&reply[4])) == 0 {
			rtts = append(rtts, rtt)
		}
		select {
		case <-time.After(interval):
		case <-ctx.Done():
		}
	}
	return rtts, sent, nil
}
