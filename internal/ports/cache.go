package ports

import (
	"context"
	"time"
)

// Cache is the port for key-value caching.
// Current adapter: Redis. Could swap to memcached or in-memory for tests.
type Cache interface {
	Set(ctx context.Context, key string, value interface{}, ttl time.Duration) error
	Get(ctx context.Context, key string) (string, error)
	Delete(ctx context.Context, key string) error
	Exists(ctx context.Context, key string) (bool, error)
}
