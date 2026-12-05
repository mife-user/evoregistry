package alias

import (
	"context"
	"fmt"
	goruntime "runtime"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

func setupBenchRouter(b *testing.B, count int) *Router {
	b.Helper()
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		b.Fatal(err)
	}
	rt := NewRouter(st, events.NewMemoryBus(64))
	for i := 0; i < count; i++ {
		name := fmt.Sprintf("tool:bench_%d", i)
		aliasURI := name + "@stable"
		if _, err := rt.BindDirect(aliasURI, name, fmt.Sprintf("sha256:v1-%d", i), v1.SideEffectReadOnly); err != nil {
			b.Fatal(err)
		}
	}
	return rt
}

func BenchmarkRouterResolveDirect(b *testing.B) {
	rt := setupBenchRouter(b, 100)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := rt.Resolve("tool:bench_42@stable"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRouterResolveDirectParallel(b *testing.B) {
	rt := setupBenchRouter(b, 100)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := rt.Resolve("tool:bench_42@stable"); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkRouterResolveShadowMirror(b *testing.B) {
	rt := setupBenchRouter(b, 10)
	if _, err := rt.StartCandidateRollout(context.Background(), "tool:bench_3@stable", "sha256:v2-3", true, 5); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := rt.Resolve("tool:bench_3@stable"); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkRouterInstantRollback(b *testing.B) {
	rt := setupBenchRouter(b, 1)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		_, _ = rt.StartCandidateRollout(ctx, "tool:bench_0@stable", "sha256:v2", true, 5)
		b.StartTimer()
		if _, err := rt.InstantRollback(ctx, "tool:bench_0@stable", "bench"); err != nil {
			b.Fatal(err)
		}
	}
}

func TestRouterPerformanceSLOs(t *testing.T) {
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	rt := NewRouter(st, events.NewMemoryBus(64))
	ctx := context.Background()

	const totalRoutes = 1000
	for i := 0; i < totalRoutes; i++ {
		name := fmt.Sprintf("tool:slo_%d", i)
		if _, err := rt.BindDirect(name+"@stable", name, fmt.Sprintf("sha256:p1-%d", i), v1.SideEffectReadOnly); err != nil {
			t.Fatal(err)
		}
	}

	// 1. 10,000 次并发 Resolve（混杂并发路由切换）校验 P99 < 1ms
	const resolveSamples = 10000
	latencies := make([]time.Duration, resolveSamples)
	var wg sync.WaitGroup
	stopWriter := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopWriter:
				return
			default:
				_, _ = rt.StartCandidateRollout(ctx, "tool:slo_500@stable", "sha256:cand-500", true, 5)
				_, _ = rt.InstantRollback(ctx, "tool:slo_500@stable", "churn")
			}
		}
	}()

	const workers = 4
	perWorker := resolveSamples / workers
	var readWG sync.WaitGroup
	for w := 0; w < workers; w++ {
		readWG.Add(1)
		go func(workerIdx int) {
			defer readWG.Done()
			base := workerIdx * perWorker
			for i := 0; i < perWorker; i++ {
				aliasURI := fmt.Sprintf("tool:slo_%d@stable", (base+i)%totalRoutes)
				start := time.Now()
				if _, err := rt.Resolve(aliasURI); err != nil {
					t.Errorf("resolve failed: %v", err)
					return
				}
				latencies[base+i] = time.Since(start)
			}
		}(w)
	}
	readWG.Wait()
	close(stopWriter)
	wg.Wait()

	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	p50 := latencies[int(float64(resolveSamples)*0.50)]
	p95 := latencies[int(float64(resolveSamples)*0.95)]
	p99 := latencies[int(float64(resolveSamples)*0.99)]
	t.Logf("Router Resolve 10k concurrent latencies: P50=%s P95=%s P99=%s", p50, p95, p99)
	if p99 >= time.Millisecond {
		t.Fatalf("SLO breach: Resolve P99=%s >= 1ms", p99)
	}

	// 2. 100 次 InstantRollback 校验最大耗时 < 50ms
	var maxRollback time.Duration
	for i := 0; i < 100; i++ {
		_, _ = rt.StartCandidateRollout(ctx, "tool:slo_1@stable", fmt.Sprintf("sha256:cand-%d", i), true, 5)
		start := time.Now()
		if _, err := rt.InstantRollback(ctx, "tool:slo_1@stable", "slo test"); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d > maxRollback {
			maxRollback = d
		}
	}
	t.Logf("Router InstantRollback max latency (100 runs): %s", maxRollback)
	if maxRollback >= 50*time.Millisecond {
		t.Fatalf("SLO breach: InstantRollback max=%s >= 50ms", maxRollback)
	}

	// 3. 1,000 条路由快照内存占用 < 64MB
	goruntime.GC()
	var ms goruntime.MemStats
	goruntime.ReadMemStats(&ms)
	t.Logf("HeapAlloc with %d routes: %.2f MB", totalRoutes, float64(ms.HeapAlloc)/(1024*1024))
	if ms.HeapAlloc >= 64*1024*1024 {
		t.Fatalf("SLO breach: HeapAlloc=%d bytes >= 64MB", ms.HeapAlloc)
	}
}
