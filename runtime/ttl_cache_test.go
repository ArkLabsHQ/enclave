package runtime

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestTTLCacheGet(t *testing.T) {
	boom := errors.New("boom")
	for _, tc := range []struct {
		name       string
		ttl        time.Duration
		maxEntries int
		loads      []scriptedLoad
		steps      []ttlCacheStep
		want       ttlCacheRun
	}{
		{
			name: "serves a value until it expires",
			ttl:  20 * time.Millisecond, maxEntries: 8,
			loads: []scriptedLoad{{value: "one", cacheable: true}, {value: "two", cacheable: true}},
			steps: []ttlCacheStep{{key: "a"}, {key: "a"}, {wait: 30 * time.Millisecond, key: "a"}},
			want:  ttlCacheRun{reads: []ttlCacheRead{{value: "one"}, {value: "one"}, {value: "two"}}, loads: 2},
		},
		{
			name: "does not cache an error",
			ttl:  time.Hour, maxEntries: 8,
			loads: []scriptedLoad{{err: boom}, {value: "one", cacheable: true}},
			steps: []ttlCacheStep{{key: "a"}, {key: "a"}},
			want:  ttlCacheRun{reads: []ttlCacheRead{{err: "boom"}, {value: "one"}}, loads: 2},
		},
		{
			name: "does not serve an expired value after a failed load",
			ttl:  20 * time.Millisecond, maxEntries: 8,
			loads: []scriptedLoad{{value: "one", cacheable: true}, {err: boom}},
			steps: []ttlCacheStep{{key: "a"}, {wait: 30 * time.Millisecond, key: "a"}},
			want:  ttlCacheRun{reads: []ttlCacheRead{{value: "one"}, {err: "boom"}}, loads: 2},
		},
		{
			name: "does not cache what the load marks uncacheable",
			ttl:  time.Hour, maxEntries: 8,
			loads: []scriptedLoad{{value: "one"}, {value: "two", cacheable: true}},
			steps: []ttlCacheStep{{key: "a"}, {key: "a"}},
			want:  ttlCacheRun{reads: []ttlCacheRead{{value: "one"}, {value: "two"}}, loads: 2},
		},
		{
			name: "a full cache serves without caching",
			ttl:  time.Hour, maxEntries: 1,
			loads: []scriptedLoad{
				{value: "a1", cacheable: true},
				{value: "b1", cacheable: true},
				{value: "b2", cacheable: true},
			},
			steps: []ttlCacheStep{{key: "a"}, {key: "b"}, {key: "b"}, {key: "a"}},
			want: ttlCacheRun{
				reads: []ttlCacheRead{{value: "a1"}, {value: "b1"}, {value: "b2"}, {value: "a1"}},
				loads: 3,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache := newTTLCache[string](tc.ttl, tc.maxEntries)
			source := &scriptedSource{loads: tc.loads}
			got := ttlCacheRun{}
			for _, step := range tc.steps {
				time.Sleep(step.wait)
				value, err := cache.get(context.Background(), step.key, source.load)
				got.reads = append(got.reads, ttlCacheRead{value: value, err: errorText(err)})
			}
			got.loads = source.calls

			require.Equal(t, tc.want, got)
		})
	}
}

// Callers asking for a key while it loads share that one load.
func TestTTLCacheSharesOneLoad(t *testing.T) {
	cache := newTTLCache[string](time.Hour, 8)
	loadStarted, finishLoad := make(chan struct{}), make(chan struct{})
	var loadCount atomic.Int32
	slowLoad := func(context.Context) (string, bool, error) {
		if loadCount.Add(1) == 1 {
			close(loadStarted) // a second load fails the count below instead of panicking here
		}
		<-finishLoad
		return "one", true, nil
	}
	readings := make(chan string, 2)
	readA := func() {
		value, _ := cache.get(context.Background(), "a", slowLoad)
		readings <- value
	}

	go readA()
	<-loadStarted // the first caller is inside the load
	go readA()
	time.Sleep(20 * time.Millisecond) // lets the second caller join it
	close(finishLoad)

	// Two callers, one load: the second shares the first's result.
	require.Equal(t,
		[]any{"one", "one", int32(1)},
		[]any{<-readings, <-readings, loadCount.Load()})
}

// A caller whose context ends stops waiting; the load it started still lands in the cache.
func TestTTLCacheCallerStopsWaiting(t *testing.T) {
	cache := newTTLCache[string](time.Hour, 8)
	release := make(chan struct{})
	var loads atomic.Int32
	load := func(context.Context) (string, bool, error) {
		loads.Add(1)
		<-release
		return "one", true, nil
	}
	gone, cancel := context.WithCancel(context.Background())
	cancel()

	_, abandoned := cache.get(gone, "a", load)
	close(release)
	value, err := cache.get(context.Background(), "a", load)

	require.Equal(t,
		[]any{context.Canceled, "one", nil, int32(1)},
		[]any{abandoned, value, err, loads.Load()})
}

// A shared load ends at loadTimeout even when its callers wait without a deadline.
func TestTTLCacheBoundsASharedLoad(t *testing.T) {
	cache := newTTLCache[string](time.Hour, 8)
	cache.loadTimeout = 20 * time.Millisecond
	load := func(ctx context.Context) (string, bool, error) {
		<-ctx.Done()
		return "", false, ctx.Err()
	}

	_, err := cache.get(context.Background(), "a", load)

	require.ErrorIs(t, err, context.DeadlineExceeded)
}

type ttlCacheStep struct {
	wait time.Duration
	key  string
}

type ttlCacheRead struct {
	value string
	err   string
}

type ttlCacheRun struct {
	reads []ttlCacheRead
	loads int
}

type scriptedLoad struct {
	value     string
	cacheable bool
	err       error
}

// scriptedSource answers each load with the next scripted result.
type scriptedSource struct {
	loads []scriptedLoad
	calls int
}

func (s *scriptedSource) load(context.Context) (string, bool, error) {
	next := s.loads[s.calls]
	s.calls++
	return next.value, next.cacheable, next.err
}
