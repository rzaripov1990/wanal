package netcheck

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	speedUpBytes   = 25_000_000
	speedTotalTime = 60 * time.Second
)

// Адреса теста скорости (переменные — чтобы тесты могли подставить локальный сервер).
var (
	speedDownURL = "https://speed.cloudflare.com/__down?bytes=50000000"
	speedUpURL   = "https://speed.cloudflare.com/__up"
)

// SpeedResult — итог теста скорости, Мбит/с.
type SpeedResult struct {
	Time     time.Time `json:"time"`
	DownMbps float64   `json:"down_mbps"`
	UpMbps   float64   `json:"up_mbps"`
	Err      string    `json:"err,omitempty"`
}

// zeroReader бесконечно отдаёт нули; ограничивается io.LimitReader.
type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// SpeedTest запускается только по явной команде пользователя: единственный запрос наружу, кроме пингов.
func SpeedTest(ctx context.Context) SpeedResult {
	ctx, cancel := context.WithTimeout(ctx, speedTotalTime)
	defer cancel()
	res := SpeedResult{Time: time.Now()}
	cl := &http.Client{}

	down, err := speedDownload(ctx, cl)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	res.DownMbps = down
	up, err := speedUpload(ctx, cl)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	res.UpMbps = up
	return res
}

func mbps(bytes int64, d time.Duration) float64 {
	if d <= 0 {
		return 0
	}
	return float64(bytes) * 8 / d.Seconds() / 1e6
}

func speedDownload(ctx context.Context, cl *http.Client) (float64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, speedDownURL, nil)
	if err != nil {
		return 0, err
	}
	t0 := time.Now()
	resp, err := cl.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("download: %s", resp.Status)
	}
	n, err := io.Copy(io.Discard, resp.Body)
	if err != nil {
		return 0, err
	}
	return mbps(n, time.Since(t0)), nil
}

func speedUpload(ctx context.Context, cl *http.Client) (float64, error) {
	body := io.LimitReader(zeroReader{}, speedUpBytes)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, speedUpURL, body)
	if err != nil {
		return 0, err
	}
	req.ContentLength = speedUpBytes
	req.Header.Set("Content-Type", "application/octet-stream")
	t0 := time.Now()
	resp, err := cl.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("upload: %s", resp.Status)
	}
	return mbps(speedUpBytes, time.Since(t0)), nil
}
