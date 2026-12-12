//go:build !windows

package netcheck

import (
	"context"
	"time"

	probing "github.com/prometheus-community/pro-bing"
)

// icmpPing использует pro-bing в непривилегированном режиме (ICMP через UDP-сокет; работает на macOS без root).
func icmpPing(ctx context.Context, host string, count int, interval, timeout time.Duration) ([]time.Duration, int, error) {
	p, err := probing.NewPinger(host)
	if err != nil {
		return nil, 0, err
	}
	p.SetPrivileged(false)
	p.Count = count
	p.Interval = interval
	p.Timeout = time.Duration(count)*interval + timeout
	var rtts []time.Duration
	p.OnRecv = func(pkt *probing.Packet) { rtts = append(rtts, pkt.Rtt) }
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			p.Stop()
		case <-done:
		}
	}()
	if err := p.Run(); err != nil {
		return nil, 0, err
	}
	return rtts, p.PacketsSent, nil
}
