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
	rt := setupBenchRouter(b, 100)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		aliasURI := fmt.Sprintf("tool:bench_%d@stable", i%100)
		if _, err := rt.StartCandidateRollout(ctx, aliasURI, "sha256:v2", true, 5); err != nil {
			b.Fatal(err)
		}
		if _, err := rt.InstantRollback(ctx, aliasURI, "bench"); err != nil {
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

	// 1. 分批采样测量并发 Resolve 延迟（避免 Windows 计时刻度下 ~30ns 样本退化为 0s）：
	// 4 个读协程 × 200 批 × 每批 500 次 = 400,000 次解析（混杂并发路由切换）
	const workers = 4
	const batchesPerWorker = 200
	const batchSize = 500
	totalBatches := workers * batchesPerWorker
	amortizedPerOp := make([]time.Duration, totalBatches)

	var writerWG sync.WaitGroup
	stopWriter := make(chan struct{})
	writerWG.Add(1)
	go func() {
		defer writerWG.Done()
		for {
			select {
			case <-stopWriter:
				return
			default:
				if _, err := rt.StartCandidateRollout(ctx, "tool:slo_500@stable", "sha256:cand-500", true, 5); err != nil {
					t.Errorf("concurrent StartCandidateRollout failed: %v", err)
					return
				}
				if _, err := rt.InstantRollback(ctx, "tool:slo_500@stable", "churn"); err != nil {
					t.Errorf("concurrent InstantRollback failed: %v", err)
					return
				}
			}
		}
	}()

	var readWG sync.WaitGroup
	for w := 0; w < workers; w++ {
		readWG.Add(1)
		go func(workerIdx int) {
			defer readWG.Done()
			base := workerIdx * batchesPerWorker
			for bIdx := 0; bIdx < batchesPerWorker; bIdx++ {
				start := time.Now()
				for i := 0; i < batchSize; i++ {
					aliasURI := fmt.Sprintf("tool:slo_%d@stable", (bIdx*batchSize+i)%totalRoutes)
					if _, err := rt.Resolve(aliasURI); err != nil {
						t.Errorf("resolve failed: %v", err)
						return
					}
				}
				elapsed := time.Since(start)
				amortizedPerOp[base+bIdx] = elapsed / batchSize
			}
		}(w)
	}
	readWG.Wait()
	close(stopWriter)
	writerWG.Wait()

	sort.Slice(amortizedPerOp, func(i, j int) bool { return amortizedPerOp[i] < amortizedPerOp[j] })
	p50 := amortizedPerOp[int(float64(totalBatches)*0.50)]
	p95 := amortizedPerOp[int(float64(totalBatches)*0.95)]
	p99 := amortizedPerOp[int(float64(totalBatches)*0.99)]
	t.Logf("Router Resolve 400k concurrent (800 batches x 500) amortized per-op latencies: P50=%s P95=%s P99=%s", p50, p95, p99)
	if p99 >= time.Millisecond {
		t.Fatalf("SLO breach: Resolve P99=%s >= 1ms", p99)
	}

	// 2. 100 次 InstantRollback 校验最大耗时 < 50ms
	var maxRollback time.Duration
	for i := 0; i < 100; i++ {
		if _, err := rt.StartCandidateRollout(ctx, "tool:slo_1@stable", fmt.Sprintf("sha256:cand-%d", i), true, 5); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if _, err := rt.InstantRollback(ctx, "tool:slo_1@stable", "slo test"); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d > maxRollback {
			maxRollback = d
		}
	}
	t.Logf("Router InstantRollback max latency (100 runs, 1000 routes): %s", maxRollback)
	if maxRollback >= 50*time.Millisecond {
		t.Fatalf("SLO breach: InstantRollback max=%s >= 50ms", maxRollback)
	}

	// 3. 1,000 条路由快照内存占用 < 64MB（通过 KeepAlive 确保 GC 不提前回收待测对象）
	goruntime.GC()
	var ms goruntime.MemStats
	goruntime.ReadMemStats(&ms)
	goruntime.KeepAlive(rt)
	goruntime.KeepAlive(st)
	t.Logf("Go HeapAlloc with %d live routes: %.2f MB", totalRoutes, float64(ms.HeapAlloc)/(1024*1024))
	if ms.HeapAlloc >= 64*1024*1024 {
		t.Fatalf("SLO breach: HeapAlloc=%d bytes >= 64MB", ms.HeapAlloc)
	}
}
