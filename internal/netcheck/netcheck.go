// Package netcheck измеряет качество связи: пинг до шлюза и публичных DNS, тест скорости по запросу.
package netcheck

import (
	"context"
	"errors"
	"math"
	"net"
	"sync"
	"syscall"
	"time"
)

const (
	// DefaultCount — число пакетов в серии (20–30 по ТЗ).
	DefaultCount = 25
	pingInterval = 100 * time.Millisecond
	pingTimeout  = 1000 * time.Millisecond

	TargetCloudflare = "1.1.1.1"
	TargetGoogle     = "8.8.8.8"
)

// Stats — итог серии пингов; время в миллисекундах.
type Stats struct {
	Host    string  `json:"host"`
	Sent    int     `json:"sent"`
	Recv    int     `json:"recv"`
	LossPct float64 `json:"loss_pct"`
	Min     float64 `json:"min_ms"`
	Avg     float64 `json:"avg_ms"`
	Max     float64 `json:"max_ms"`
	Jitter  float64 `json:"jitter_ms"`
	Method  string  `json:"method"` // "icmp" или "tcp"
	Err     string  `json:"err,omitempty"`
}

// OK — получен хотя бы один ответ.
func (s *Stats) OK() bool { return s != nil && s.Recv > 0 }

// Result — результат проверки связи за один цикл.
type Result struct {
	Time       time.Time `json:"time"`
	Gateway    string    `json:"gateway"`
	GW         *Stats    `json:"gw,omitempty"`
	Cloudflare *Stats    `json:"cloudflare,omitempty"`
	Google     *Stats    `json:"google,omitempty"`
}

// GWOrNil возвращает статистику шлюза; безопасно вызывать на nil-результате.
func (r *Result) GWOrNil() *Stats {
	if r == nil {
		return nil
	}
	return r.GW
}

// Internet возвращает лучшую по потерям статистику до интернета (1.1.1.1 / 8.8.8.8).
func (r *Result) Internet() *Stats {
	if r == nil {
		return nil
	}
	a, b := r.Cloudflare, r.Google
	switch {
	case !a.OK():
		return b
	case !b.OK():
		return a
	case b.LossPct < a.LossPct || (b.LossPct == a.LossPct && b.Avg < a.Avg):
		return b
	}
	return a
}

// Run пингует шлюз и два публичных адреса параллельно.
func Run(ctx context.Context, count int) *Result {
	if count <= 0 {
		count = DefaultCount
	}
	res := &Result{Time: time.Now()}
	gw, _ := DefaultGateway()
	res.Gateway = gw

	var wg sync.WaitGroup
	run := func(host string, dst **Stats) {
		defer wg.Done()
		*dst = Ping(ctx, host, count)
	}
	if gw != "" {
		wg.Add(1)
		go run(gw, &res.GW)
	}
	wg.Add(2)
	go run(TargetCloudflare, &res.Cloudflare)
	go run(TargetGoogle, &res.Google)
	wg.Wait()
	return res
}

// Ping делает серию из count пакетов. Сначала ICMP; если он недоступен или все пакеты потеряны —
// запасной вариант: время TCP-подключения.
func Ping(ctx context.Context, host string, count int) *Stats {
	rtts, sent, err := icmpPing(ctx, host, count, pingInterval, pingTimeout)
	if err == nil && len(rtts) > 0 {
		return buildStats(host, "icmp", sent, rtts)
	}
	trtts, tsent, terr := tcpPing(ctx, host, count, pingInterval, pingTimeout)
	if len(trtts) > 0 {
		return buildStats(host, "tcp", tsent, trtts)
	}
	st := buildStats(host, "icmp", max(sent, tsent), nil)
	switch {
	case err != nil:
		st.Err = err.Error()
	case terr != nil:
		st.Err = terr.Error()
	}
	return st
}

func buildStats(host, method string, sent int, rtts []time.Duration) *Stats {
	st := &Stats{Host: host, Method: method, Sent: sent, Recv: len(rtts)}
	if sent > 0 {
		st.LossPct = 100 * float64(sent-len(rtts)) / float64(sent)
	}
	if len(rtts) == 0 {
		return st
	}
	ms := func(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
	st.Min = math.MaxFloat64
	var sum, jsum float64
	for i, d := range rtts {
		v := ms(d)
		sum += v
		st.Min = math.Min(st.Min, v)
		st.Max = math.Max(st.Max, v)
		if i > 0 {
			jsum += math.Abs(v - ms(rtts[i-1]))
		}
	}
	st.Avg = sum / float64(len(rtts))
	if len(rtts) > 1 {
		st.Jitter = jsum / float64(len(rtts)-1)
	}
	return st
}

// tcpPorts — порты, которые пробует запасной TCP-пинг (первый ответивший используется для серии).
var tcpPorts = []string{"443", "80", "53"}

// tcpPing измеряет время установления TCP-соединения. Отказ в соединении (RST) тоже считается
// ответом хоста — роутеры часто не слушают ни один порт, но отвечают RST.
func tcpPing(ctx context.Context, host string, count int, interval, timeout time.Duration) ([]time.Duration, int, error) {
	ports := tcpPorts
	var lastErr error
	probe := func(port string) (time.Duration, bool) {
		d := net.Dialer{Timeout: timeout}
		t0 := time.Now()
		c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
		rtt := time.Since(t0)
		if err == nil {
			c.Close()
			return rtt, true
		}
		if errors.Is(err, syscall.ECONNREFUSED) || isRefused(err) {
			return rtt, true
		}
		lastErr = err
		return 0, false
	}
	port := ""
	for _, p := range ports {
		if _, ok := probe(p); ok {
			port = p
			break
		}
	}
	if port == "" {
		return nil, 1, lastErr
	}
	var rtts []time.Duration
	sent := 0
	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			break
		}
		sent++
		if rtt, ok := probe(port); ok {
			rtts = append(rtts, rtt)
		}
		select {
		case <-time.After(interval):
		case <-ctx.Done():
		}
	}
	return rtts, sent, lastErr
}
