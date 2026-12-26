package web

import (
	"sync"
	"time"
)

const requestsPerMinute = 300

// limiter counts the requests of each API key in the current minute.
type limiter struct {
	mu     sync.Mutex
	minute time.Time
	counts map[int64]int
}

func newLimiter() *limiter { return &limiter{counts: map[int64]int{}} }

// take uses up one request, or returns how long the key must wait.
func (limiter *limiter) take(key int64, now time.Time) time.Duration {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	if minute := now.Truncate(time.Minute); !minute.Equal(limiter.minute) {
		limiter.minute, limiter.counts = minute, map[int64]int{}
	}
	limiter.counts[key]++
	if limiter.counts[key] > requestsPerMinute {
		return limiter.minute.Add(time.Minute).Sub(now)
	}
	return 0
}
