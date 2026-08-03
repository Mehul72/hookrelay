package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type run struct {
	Profile   string  `json:"profile"`
	Ingestion float64 `json:"ingestion_throughput_per_second"`
	Delivery  float64 `json:"delivery_throughput_per_second"`
	Median    float64 `json:"median_ingestion_latency_ms"`
	P95       float64 `json:"p95_ingestion_latency_ms"`
	P99       float64 `json:"p99_ingestion_latency_ms"`
	Success   float64 `json:"successful_delivery_rate"`
	Duplicate float64 `json:"duplicate_delivery_rate"`
	Recovery  float64 `json:"recovery_time_ms"`
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: report result-dir")
		os.Exit(2)
	}
	files, err := filepath.Glob(filepath.Join(os.Args[1], "*.json"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	groups := map[string][]run{}
	for _, path := range files {
		if strings.HasPrefix(filepath.Base(path), "machine-") {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read %s: %v\n", path, err)
			os.Exit(1)
		}
		var r run
		if err := json.Unmarshal(data, &r); err != nil {
			fmt.Fprintf(os.Stderr, "decode %s: %v\n", path, err)
			os.Exit(1)
		}
		groups[r.Profile] = append(groups[r.Profile], r)
	}

	fmt.Print(`# HookRelay benchmark report

Median of three measured runs after warm-up. Zero means the metric does not apply to that profile.

| Profile | Ingest/s | Delivery/s | p50 ms | p95 ms | p99 ms | Success | Duplicate | Recovery ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
`)

	names := make([]string, 0, len(groups))
	for name := range groups {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		runs := groups[name]
		fmt.Printf(
			"| %s | %.1f | %.1f | %.2f | %.2f | %.2f | %.2f%% | %.2f%% | %.0f |\n",
			name,
			median(runs, func(r run) float64 { return r.Ingestion }),
			median(runs, func(r run) float64 { return r.Delivery }),
			median(runs, func(r run) float64 { return r.Median }),
			median(runs, func(r run) float64 { return r.P95 }),
			median(runs, func(r run) float64 { return r.P99 }),
			100*median(runs, func(r run) float64 { return r.Success }),
			100*median(runs, func(r run) float64 { return r.Duplicate }),
			median(runs, func(r run) float64 { return r.Recovery }),
		)
	}

	fmt.Println("\nConfiguration: 1 API instance, 2 outbox publishers, 2 delivery workers × 32 handlers, 12 Kafka partitions, 1 KiB payload, no explicit Compose CPU/memory limits.")
	fmt.Println("Duplicate rate includes configured retries after the first request for a delivery ID. Raw JSON and machine details are stored beside this report.")
}

func median(v []run, value func(run) float64) float64 {
	x := make([]float64, len(v))
	for i := range v {
		x[i] = value(v[i])
	}
	sort.Float64s(x)
	if len(x) == 0 {
		return 0
	}
	return x[len(x)/2]
}
