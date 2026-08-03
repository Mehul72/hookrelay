package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type result struct {
	Profile                string  `json:"profile"`
	Events                 int     `json:"events"`
	Successful             int     `json:"successful"`
	Failed                 int     `json:"failed"`
	IngestionThroughput    float64 `json:"ingestion_throughput_per_second"`
	DeliveryThroughput     float64 `json:"delivery_throughput_per_second,omitempty"`
	MedianMS               float64 `json:"median_ingestion_latency_ms"`
	P95MS                  float64 `json:"p95_ingestion_latency_ms"`
	P99MS                  float64 `json:"p99_ingestion_latency_ms"`
	SuccessfulDeliveryRate float64 `json:"successful_delivery_rate,omitempty"`
	DuplicateDeliveryRate  float64 `json:"duplicate_delivery_rate,omitempty"`
	RecoveryMS             float64 `json:"recovery_time_ms,omitempty"`
	DurationMS             float64 `json:"duration_ms"`
	PayloadBytes           int     `json:"payload_bytes"`
}

type eventResponse struct {
	DeliveryID string `json:"delivery_id"`
}
type deliveryResponse struct {
	State string `json:"state"`
}
type receiverReport struct {
	TotalRequests       int `json:"total_requests"`
	UniqueDeliveries    int `json:"unique_deliveries"`
	DuplicateDeliveries int `json:"duplicate_deliveries"`
}

func main() {
	api := flag.String("api", "http://localhost:8080", "API base URL")
	key := flag.String("key", "", "API key")
	endpoint := flag.String("endpoint", "", "endpoint UUID")
	profile := flag.String("profile", "success", "profile name")
	n := flag.Int("events", 100, "event count")
	concurrency := flag.Int("concurrency", 20, "concurrent requests")
	wait := flag.Bool("wait", true, "wait for terminal delivery states")
	recoveryStart := flag.Int64("recovery-start-ms", 0, "unix milliseconds at worker restart")
	flag.Parse()
	if *key == "" || *endpoint == "" {
		fmt.Fprintln(os.Stderr, "-key and -endpoint are required")
		os.Exit(2)
	}
	payload := bytes.Repeat([]byte("x"), 1024)
	client := &http.Client{Timeout: 15 * time.Second}
	jobs := make(chan int)
	ids := make(chan string, *n)
	latencies := make(chan float64, *n)
	var okN, failN atomic.Int32
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < *concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				body, err := json.Marshal(map[string]any{
					"endpoint_id": *endpoint,
					"event_type":  "benchmark." + *profile,
					"payload": map[string]any{
						"sequence": j,
						"data":     string(payload),
					},
				})
				if err != nil {
					failN.Add(1)
					continue
				}
				req, _ := http.NewRequest(http.MethodPost, *api+"/v1/events", bytes.NewReader(body))
				req.Header.Set("Authorization", "Bearer "+*key)
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Idempotency-Key", fmt.Sprintf("bench-%s-%d-%d", *profile, start.UnixNano(), j))
				t0 := time.Now()
				resp, err := client.Do(req)
				latencies <- float64(time.Since(t0).Microseconds()) / 1000
				if err != nil {
					failN.Add(1)
					continue
				}
				raw, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode < 200 || resp.StatusCode >= 300 {
					failN.Add(1)
					continue
				}
				var e eventResponse
				if json.Unmarshal(raw, &e) != nil || e.DeliveryID == "" {
					failN.Add(1)
					continue
				}
				okN.Add(1)
				ids <- e.DeliveryID
			}
		}()
	}
	for i := 0; i < *n; i++ {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	close(ids)
	close(latencies)
	ingestDone := time.Now()
	deliveryIDs := make([]string, 0, *n)
	for id := range ids {
		deliveryIDs = append(deliveryIDs, id)
	}
	lats := make([]float64, 0, *n)
	for l := range latencies {
		lats = append(lats, l)
	}
	sort.Float64s(lats)
	successful := 0
	terminal := 0
	if *wait {
		deadline := time.Now().Add(90 * time.Second)
		for terminal < len(deliveryIDs) && time.Now().Before(deadline) {
			terminal = 0
			successful = 0
			for _, id := range deliveryIDs {
				req, _ := http.NewRequest(http.MethodGet, *api+"/v1/deliveries/"+id, nil)
				req.Header.Set("Authorization", "Bearer "+*key)
				resp, err := client.Do(req)
				if err != nil {
					continue
				}
				var d deliveryResponse
				_ = json.NewDecoder(resp.Body).Decode(&d)
				resp.Body.Close()
				switch d.State {
				case "succeeded":
					successful++
					terminal++
				case "dead_letter", "cancelled":
					terminal++
				}
			}
			if terminal < len(deliveryIDs) {
				time.Sleep(100 * time.Millisecond)
			}
		}
	}
	end := time.Now()
	r := result{
		Profile:             *profile,
		Events:              *n,
		Successful:          int(okN.Load()),
		Failed:              int(failN.Load()),
		IngestionThroughput: float64(okN.Load()) / ingestDone.Sub(start).Seconds(),
		MedianMS:            pct(lats, .50),
		P95MS:               pct(lats, .95),
		P99MS:               pct(lats, .99),
		DurationMS:          float64(end.Sub(start).Microseconds()) / 1000,
		PayloadBytes:        len(payload),
	}
	if *wait && end.After(ingestDone) {
		r.DeliveryThroughput = float64(terminal) / end.Sub(ingestDone).Seconds()
		if len(deliveryIDs) > 0 {
			r.SuccessfulDeliveryRate = float64(successful) / float64(len(deliveryIDs))
		}
	}
	if rr, err := client.Get("http://localhost:9000/report"); err == nil {
		var report receiverReport
		_ = json.NewDecoder(rr.Body).Decode(&report)
		rr.Body.Close()
		if report.TotalRequests > 0 {
			r.DuplicateDeliveryRate = float64(report.DuplicateDeliveries) / float64(report.TotalRequests)
		}
	}
	if *recoveryStart > 0 {
		r.RecoveryMS = float64(end.UnixMilli() - *recoveryStart)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(r)
}

func pct(v []float64, p float64) float64 {
	if len(v) == 0 {
		return 0
	}
	i := int(float64(len(v)-1) * p)
	return v[i]
}
