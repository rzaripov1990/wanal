package netcheck

import (
	"context"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func ms(v ...float64) []time.Duration {
	out := make([]time.Duration, len(v))
	for i, x := range v {
		out[i] = time.Duration(x * float64(time.Millisecond))
	}
	return out
}

func near(a, b float64) bool { return math.Abs(a-b) < 1e-6 }

func TestBuildStats(t *testing.T) {
	// 4 ответа из 5: 10, 20, 10, 40 мс.
	st := buildStats("h", "icmp", 5, ms(10, 20, 10, 40))
	if st.Recv != 4 || !near(st.LossPct, 20) || !near(st.Avg, 20) || !near(st.Min, 10) || !near(st.Max, 40) {
		t.Errorf("%+v", st)
	}
	// Джиттер — среднее |Δ| соседних: (10+10+30)/3.
	if !near(st.Jitter, 50.0/3) {
		t.Errorf("jitter=%v", st.Jitter)
	}
	empty := buildStats("h", "icmp", 25, nil)
	if empty.OK() || !near(empty.LossPct, 100) {
		t.Errorf("все потеряны: %+v", empty)
	}
	if (*Stats)(nil).OK() {
		t.Error("nil не OK")
	}
}

func TestInternetPicksBest(t *testing.T) {
	r := &Result{
		Cloudflare: &Stats{Recv: 20, Sent: 25, LossPct: 20, Avg: 10},
		Google:     &Stats{Recv: 25, Sent: 25, LossPct: 0, Avg: 80},
	}
	if r.Internet() != r.Google {
		t.Error("выбирается цель с меньшими потерями")
	}
	r.Google = &Stats{}
	if r.Internet() != r.Cloudflare {
		t.Error("недоступная цель пропускается")
	}
	var nilRes *Result
	if nilRes.Internet() != nil || nilRes.GWOrNil() != nil {
		t.Error("nil-безопасность")
	}
}

func withTCPPorts(t *testing.T, ports ...string) {
	t.Helper()
	old := tcpPorts
	tcpPorts = ports
	t.Cleanup(func() { tcpPorts = old })
}

func TestTCPPingOpenPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("нет loopback:", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	withTCPPorts(t, strconv.Itoa(ln.Addr().(*net.TCPAddr).Port))
	rtts, sent, err := tcpPing(context.Background(), "127.0.0.1", 5, time.Millisecond, time.Second)
	if err != nil && len(rtts) == 0 {
		t.Fatal(err)
	}
	if sent != 5 || len(rtts) != 5 {
		t.Errorf("sent=%d recv=%d", sent, len(rtts))
	}
	st := buildStats("127.0.0.1", "tcp", sent, rtts)
	if st.LossPct != 0 || st.Max < 0 { // на Windows loopback-замер может быть ровно 0 из-за разрешения таймера
		t.Errorf("%+v", st)
	}
}

// Закрытый порт на loopback отвечает RST — для запасного пинга это валидный ответ хоста.
func TestTCPPingRefusedCountsAsReply(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("нет loopback:", err)
	}
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	ln.Close() // порт освобождён: подключение будет отклонено
	withTCPPorts(t, port)
	rtts, sent, _ := tcpPing(context.Background(), "127.0.0.1", 3, time.Millisecond, 500*time.Millisecond)
	if sent != 3 || len(rtts) != 3 {
		t.Errorf("sent=%d recv=%d", sent, len(rtts))
	}
}

func TestTCPPingNoAnswer(t *testing.T) {
	// 192.0.2.0/24 (TEST-NET-1) не маршрутизируется: ответа нет.
	withTCPPorts(t, "9")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	rtts, _, _ := tcpPing(ctx, "192.0.2.1", 2, time.Millisecond, 200*time.Millisecond)
	if len(rtts) != 0 {
		t.Errorf("неожиданный ответ: %v", rtts)
	}
}

func TestSpeedTest(t *testing.T) {
	const downBytes = 2_000_000
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/down":
			w.Write(make([]byte, downBytes))
		case "/up":
			n, _ := io.Copy(io.Discard, r.Body)
			if n != speedUpBytes {
				http.Error(w, "bad size", http.StatusBadRequest)
			}
		}
	}))
	defer srv.Close()
	oldD, oldU := speedDownURL, speedUpURL
	speedDownURL, speedUpURL = srv.URL+"/down", srv.URL+"/up"
	defer func() { speedDownURL, speedUpURL = oldD, oldU }()

	res := SpeedTest(context.Background())
	if res.Err != "" || res.DownMbps <= 0 || res.UpMbps <= 0 {
		t.Errorf("%+v", res)
	}
}

func TestSpeedTestError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	oldD := speedDownURL
	speedDownURL = srv.URL
	defer func() { speedDownURL = oldD }()
	if res := SpeedTest(context.Background()); res.Err == "" {
		t.Error("ожидалась ошибка при HTTP 503")
	}
}
