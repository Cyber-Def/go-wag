package wag

import (
	"context"
	"sync"
	"time"
)

// ReplayStore enforces single-use JTI replay protection scoped by Workload Identity
// Provider registration ID (WAG §6.1, §10).
//
// Consume atomically records (registrationID, jti) until expiresAt.
// It returns (true, nil) if the JTI was unseen and has now been consumed,
// or (false, nil) if the JTI was already used (replay detected).
type ReplayStore interface {
	Consume(ctx context.Context, registrationID, jti string, expiresAt time.Time) (bool, error)
}

// MemoryReplayStore is a thread-safe, bounded, self-pruning in-memory ReplayStore
// suitable for single-instance deployments and tests. For multi-instance horizontal
// production deployments, provide a distributed ReplayStore (e.g., Redis SET NX PX).
type MemoryReplayStore struct {
	maxEntries int
	now        func() time.Time

	mu      sync.Mutex
	entries map[string]time.Time
}

// NewMemoryReplayStore creates a bounded in-memory ReplayStore.
// If maxEntries <= 0, DefaultMaxReplayEntries (100,000) is used.
func NewMemoryReplayStore(maxEntries int) *MemoryReplayStore {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxReplayEntries
	}
	return &MemoryReplayStore{
		maxEntries: maxEntries,
		now:        time.Now,
		entries:    make(map[string]time.Time),
	}
}

// Consume atomically marks (registrationID, jti) as spent until expiresAt.
// It returns an error when capacity is exhausted by unexpired entries.
func (s *MemoryReplayStore) Consume(_ context.Context, registrationID, jti string, expiresAt time.Time) (bool, error) {
	key := PrincipalKey(registrationID, jti)

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()

	if existingExp, exists := s.entries[key]; exists {
		if now.Before(existingExp) {
			return false, nil
		}
		delete(s.entries, key)
	}

	if len(s.entries) >= s.maxEntries {
		s.pruneExpiredLocked(now)
	}
	if len(s.entries) >= s.maxEntries {
		return false, NewError(ErrServerError, "replay store is full")
	}

	if !expiresAt.After(now) {
		expiresAt = now.Add(time.Second)
	}
	s.entries[key] = expiresAt
	return true, nil
}

// Len returns the number of currently tracked JTI entries (for diagnostics/tests).
func (s *MemoryReplayStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}

func (s *MemoryReplayStore) pruneExpiredLocked(now time.Time) {
	for k, exp := range s.entries {
		if !now.Before(exp) {
			delete(s.entries, k)
		}
	}
}
