package runtime

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSSMTTLCacheMustGet(t *testing.T) {
	ctx := context.Background()

	t.Run("disabled", func(t *testing.T) {
		fake := &fakeSSM{params: map[string]string{"/key": "one"}}
		ssm := NewSSMTTLCache(NewSSM(fake), 0)

		got, err := ssm.MustGet(ctx, "/key")
		require.NoError(t, err)
		if got != "one" {
			t.Fatalf("got %q, want %q", got, "one")
		}

		fake.params["/key"] = "two"
		got, err = ssm.MustGet(ctx, "/key")
		require.NoError(t, err)
		if got != "two" {
			t.Fatalf("got %q, want %q", got, "two")
		}
		if len(fake.calls) != 2 {
			t.Fatalf("got %d SSM calls, want 2", len(fake.calls))
		}
	})

	t.Run("caches until ttl", func(t *testing.T) {
		fake := &fakeSSM{params: map[string]string{"/key": "one"}}
		ssm := NewSSMTTLCache(NewSSM(fake), 20*time.Millisecond)

		got, err := ssm.MustGet(ctx, "/key")
		require.NoError(t, err)
		if got != "one" {
			t.Fatalf("got %q, want %q", got, "one")
		}

		fake.params["/key"] = "two"
		got, err = ssm.MustGet(ctx, "/key")
		require.NoError(t, err)
		if got != "one" {
			t.Fatalf("got %q, want cached %q", got, "one")
		}
		if len(fake.calls) != 1 {
			t.Fatalf("got %d SSM calls, want 1", len(fake.calls))
		}

		time.Sleep(30 * time.Millisecond)
		got, err = ssm.MustGet(ctx, "/key")
		require.NoError(t, err)
		if got != "two" {
			t.Fatalf("got %q, want %q", got, "two")
		}
		if len(fake.calls) != 2 {
			t.Fatalf("got %d SSM calls, want 2", len(fake.calls))
		}
	})
}

func TestSSMTTLCacheMayGetDoesNotCacheEmpty(t *testing.T) {
	ctx := context.Background()
	fake := &fakeSSM{params: map[string]string{}}
	ssm := NewSSMTTLCache(NewSSM(fake), time.Hour)

	got, err := ssm.MayGet(ctx, "/key")
	require.NoError(t, err)
	if got != "" {
		t.Fatalf("got %q, want empty", got)
	}

	fake.params["/key"] = "value"
	got, err = ssm.MayGet(ctx, "/key")
	require.NoError(t, err)
	if got != "value" {
		t.Fatalf("got %q, want %q", got, "value")
	}
	if len(fake.calls) != 2 {
		t.Fatalf("got %d SSM calls, want 2", len(fake.calls))
	}
}

func TestSSMTTLCacheMayGetWithDecryptionBypassesCache(t *testing.T) {
	ctx := context.Background()
	fake := &fakeSSM{params: map[string]string{"/key": "secret"}}
	ssm := NewSSMTTLCache(NewSSM(fake), time.Hour)

	for range 2 {
		got, err := ssm.MayGet(ctx, "/key", WithDecryption())
		require.NoError(t, err)
		require.Equal(t, "secret", got)
	}
	require.Len(t, fake.decryptedGets, 2, "decrypted reads must not be served from the cache")

	// Nor may a decrypted read seed the cache for a plain one.
	_, err := ssm.MayGet(ctx, "/key")
	require.NoError(t, err)
	require.Len(t, fake.calls, 3)
}

func TestSSMTTLCacheMustGetWithDecryptionBypassesCache(t *testing.T) {
	ctx := context.Background()
	fake := &fakeSSM{params: map[string]string{"/key": "secret"}}
	ssm := NewSSMTTLCache(NewSSM(fake), time.Hour)

	for range 2 {
		got, err := ssm.MustGet(ctx, "/key", WithDecryption())
		require.NoError(t, err)
		require.Equal(t, "secret", got)
	}
	require.Len(t, fake.decryptedGets, 2, "decrypted reads must not be served from the cache")

	// Nor may a decrypted read seed the cache for a plain one.
	_, err := ssm.MustGet(ctx, "/key")
	require.NoError(t, err)
	require.Len(t, fake.calls, 3)
}

func TestSSMTTLCacheMustGetWithoutCacheSeesAnExternalWrite(t *testing.T) {
	ctx := context.Background()
	fake := &fakeSSM{params: map[string]string{"/key": "one"}}
	ssm := NewSSMTTLCache(NewSSM(fake), time.Hour)

	_, err := ssm.MustGet(ctx, "/key")
	require.NoError(t, err)
	fake.params["/key"] = "two" // written past the cache, as an operator would

	got, err := ssm.MustGet(ctx, "/key", WithoutCache())
	require.NoError(t, err)
	require.Equal(t, "two", got)
}

func TestSSMTTLCacheSetInvalidatesCache(t *testing.T) {
	ctx := context.Background()
	fake := &fakeSSM{params: map[string]string{"/key": "one"}}
	ssm := NewSSMTTLCache(NewSSM(fake), time.Hour)

	got, err := ssm.MustGet(ctx, "/key")
	require.NoError(t, err)
	if got != "one" {
		t.Fatalf("got %q, want %q", got, "one")
	}

	require.NoError(t, ssm.Set(ctx, "/key", "two"))
	got, err = ssm.MustGet(ctx, "/key")
	require.NoError(t, err)
	if got != "two" {
		t.Fatalf("got %q, want %q", got, "two")
	}
}
