package auth

import (
	"sync"
	"time"
)

const (
	freeAttempts   = 5
	firstDelay     = time.Second
	longestDelay   = 15 * time.Minute
	attemptMemory  = time.Hour
	maxThrottleIDs = 10000
)

// Throttle slows down repeated failures for an account or an address.
type Throttle struct {
	Now     func() time.Time
	mu      sync.Mutex
	records map[string]*attempts
}

type attempts struct {
	failures int
	last     time.Time
	until    time.Time
}

func NewThrottle() *Throttle { return &Throttle{Now: time.Now, records: map[string]*attempts{}} }

// Wait returns how long the caller must wait before another try.
func (throttle *Throttle) Wait(keys ...string) time.Duration {
	throttle.mu.Lock()
	defer throttle.mu.Unlock()
	now := throttle.Now()
	var longest time.Duration
	for _, key := range keys {
		if record := throttle.records[key]; record != nil {
			longest = max(longest, record.until.Sub(now))
		}
	}
	return longest
}

// Fail records a failed try. After a few free tries, each one doubles the wait.
func (throttle *Throttle) Fail(keys ...string) {
	throttle.mu.Lock()
	defer throttle.mu.Unlock()
	now := throttle.Now()
	for key, record := range throttle.records {
		if now.Sub(record.last) > attemptMemory {
			delete(throttle.records, key)
		}
	}
	for _, key := range keys {
		record := throttle.records[key]
		if record == nil {
			if len(throttle.records) >= maxThrottleIDs {
				continue
			}
			record = &attempts{}
			throttle.records[key] = record
		}
		record.failures++
		record.last = now
		if extra := record.failures - freeAttempts; extra >= 0 {
			delay := longestDelay
			if extra < 10 {
				delay = min(longestDelay, firstDelay<<extra)
			}
			record.until = now.Add(delay)
		}
	}
}

// Clear forgets the failures of an account after a successful sign-in.
func (throttle *Throttle) Clear(key string) {
	throttle.mu.Lock()
	defer throttle.mu.Unlock()
	delete(throttle.records, key)
}
