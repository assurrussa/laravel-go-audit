package audit_test

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"

	audit "github.com/assurrussa/laravel-go-audit"
)

// BenchmarkAppend measures the journal alone, with real migrations and one
// committed transaction per operation. All updates have a prior lifetime.
// Include both server processing and the round-trip cost of each query.
func BenchmarkAppend(b *testing.B) {
	for _, test := range backends {
		b.Run(test.name, func(b *testing.B) {
			for _, size := range []int{1, 25, 100, 1000, 5000} {
				b.Run(strconv.Itoa(size), func(b *testing.B) {
					for _, shape := range []string{"Update", "Create", "Update4KiB"} {
						b.Run(shape, func(b *testing.B) {
							for _, method := range []string{"Append", "AppendMany"} {
								b.Run(method, func(b *testing.B) {
									url := testURL(b, test.env)
									benchmarkJournal(b, test.driver, url, size, shape, method)
								})
							}
						})
					}
				})
			}
		})
	}
}

func benchmarkJournal(b *testing.B, driver db.Driver, url string, size int, shape, method string) {
	b.Helper()
	var queries int
	ctx, j, _ := storage(b, driver, url, func(context.Context, db.ExecutedQuery) { queries++ })
	entries := make([]audit.Entry, size)
	for i := range entries {
		entries[i] = audit.Entry{
			Kind: audit.Created, Resource: "orders", RecordID: strconv.Itoa(i + 1),
			GroupID: "catalog", Scope: "shop/1", Action: "import", Source: audit.Queue,
			After: map[string]any{"price": 100, "phone": "555-0100"}, Masked: []string{"phone"},
		}
	}
	if shape != "Create" {
		check(b, db.Transaction(ctx, func(tx context.Context) error { return j.AppendMany(tx, entries) }))
		for i := range entries {
			e := &entries[i]
			e.Kind = audit.Updated
			e.Before = e.After
			e.After = map[string]any{"price": 110, "phone": "555-0100"}
			if shape == "Update4KiB" {
				e.Before["details"] = strings.Repeat("A", 2048)
				e.After["details"] = strings.Repeat("B", 2048)
			}
		}
	}
	samples := make([]time.Duration, 0, 100)
	queries = 0
	b.ReportAllocs()
	for b.Loop() {
		started := time.Now()
		err := db.Transaction(ctx, func(tx context.Context) error {
			if method == "AppendMany" {
				return j.AppendMany(tx, entries)
			}
			return appendOneAtATime(tx, j, entries)
		})
		if err != nil {
			b.Fatal(err)
		}
		samples = append(samples, time.Since(started))
	}
	slices.Sort(samples)
	b.ReportMetric(float64(queries)/float64(b.N), "SQL/op")
	b.ReportMetric(float64(samples[(b.N-1)/2])/1e3, "p50-us")
	b.ReportMetric(float64(samples[(95*b.N+99)/100-1])/1e3, "p95-us")
}
