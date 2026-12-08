package runtime

import (
	"context"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// ttlCacheLoadTimeout bounds a shared load, which no single caller's context ends.
const ttlCacheLoadTimeout = 30 * time.Second

// ttlCache keeps loaded values for ttl and loads each key once at a time.
type ttlCache[V any] struct {
	ttl         time.Duration
	maxEntries  int
	loadTimeout time.Duration
	loads       singleflight.Group

	mu      sync.Mutex
	entries map[string]ttlCacheEntry[V]
}

type ttlCacheEntry[V any] struct {
	value   V
	expires time.Time
}

// get serves key's unexpired value, or loads it. load says whether its value may
// be cached; errors never are, and an expired value is never served. A caller
// stops waiting when ctx ends; the shared load runs on for up to loadTimeout.
func (c *ttlCache[V]) get(
	ctx context.Context, key string, load func(context.Context) (V, bool, error),
) (V, error) {
	var zero V
	if value, ok := c.unexpired(key); ok {
		return value, nil
	}
	loaded := c.loads.DoChan(key, func() (any, error) {
		// Callers share the load, so one caller's cancellation must not fail the rest.
		loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.loadTimeout)
		defer cancel()
		value, cacheable, err := load(loadCtx)
		if err != nil {
			return nil, err
		}
		if cacheable {
			c.store(key, value)
		}
		return value, nil
	})
	select {
	case <-ctx.Done():
		return zero, ctx.Err()
	case result := <-loaded:
		if result.Err != nil {
			return zero, result.Err
		}
		value, _ := result.Val.(V)
		return value, nil
	}
}

func (c *ttlCache[V]) unexpired(key string) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok {
		var zero V
		return zero, false
	}
	if time.Now().After(entry.expires) {
		delete(c.entries, key)
		var zero V
		return zero, false
	}
	return entry.value, true
}

// store keeps value unless the cache is full of unexpired entries.
func (c *ttlCache[V]) store(key string, value V) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if len(c.entries) >= c.maxEntries {
		for k, entry := range c.entries {
			if now.After(entry.expires) {
				delete(c.entries, k)
			}
		}
	}
	if len(c.entries) >= c.maxEntries {
		return
	}
	c.entries[key] = ttlCacheEntry[V]{value: value, expires: now.Add(c.ttl)}
}

func newTTLCache[V any](ttl time.Duration, maxEntries int) *ttlCache[V] {
	return &ttlCache[V]{
		ttl: ttl, maxEntries: maxEntries, loadTimeout: ttlCacheLoadTimeout,
		entries: map[string]ttlCacheEntry[V]{},
	}
}
