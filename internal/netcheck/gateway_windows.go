//go:build windows

package netcheck

import (
	"errors"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

const ifTypeIEEE80211 = 71

// DefaultGateway возвращает IPv4-адрес шлюза по умолчанию, предпочитая Wi-Fi адаптер.
func DefaultGateway() (string, error) {
	size := uint32(15000)
	var buf []byte
	for range 3 {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_INET, windows.GAA_FLAG_INCLUDE_GATEWAYS, 0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return "", err
		}
	}
	var fallback string
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		if a.OperStatus != windows.IfOperStatusUp {
			continue
		}
		for g := a.FirstGatewayAddress; g != nil; g = g.Next {
			ip := g.Address.IP()
			if ip == nil || ip.To4() == nil || ip.Equal(net.IPv4zero) {
				continue
			}
			if a.IfType == ifTypeIEEE80211 {
				return ip.String(), nil
			}
			if fallback == "" {
				fallback = ip.String()
			}
		}
	}
	if fallback == "" {
		return "", errors.New("gateway not found")
	}
	return fallback, nil
}
