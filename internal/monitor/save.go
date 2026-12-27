package monitor

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/notify"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// start is what a new monitor remembers: everything before now is old.
func start(tx *store.Tx, kind string) (json.RawMessage, error) {
	event, err := tx.LastFindingEvent()
	if err != nil {
		return nil, err
	}
	if kind == Signal {
		event = 0 // The number belongs to findings. An open signal is news for a new monitor.
	}
	return json.Marshal(progress{Event: event, At: tx.Now})
}

// Save checks and stores a monitor. The kind of an existing one cannot change.
func Save(tx *store.Tx, item store.Monitor, actor string) (int64, error) {
	if err := Check(&item); err != nil {
		return 0, err
	}
	channels, err := tx.Channels()
	if err != nil {
		return 0, err
	}
	for _, id := range item.Channels {
		if !slices.ContainsFunc(channels, func(channel store.Channel) bool { return channel.ID == id }) {
			return 0, invalid("There is no channel with the number %d.", id)
		}
	}
	if len(item.Owner) > longestName {
		return 0, invalid("The name of the owner can have at most %d characters.", longestName)
	}
	progress, err := start(tx, item.Kind)
	if err != nil {
		return 0, err
	}
	if item.ID == 0 {
		item.Key, item.Progress, item.CreatedBy = "kubehunt-"+strings.ToLower(rand.Text()[:16]), progress, actor
		return tx.CreateMonitor(item)
	}
	before, err := tx.Monitor(item.ID)
	if err != nil {
		return 0, err
	}
	if before.Kind != item.Kind {
		return 0, invalid("The kind of a monitor cannot change. Create a new monitor.")
	}
	if err := tx.UpdateMonitor(item); err != nil {
		return 0, err
	}
	if item.Enabled && !before.Enabled {
		return item.ID, tx.RestartMonitor(item.ID, progress)
	}
	return item.ID, nil
}

// Test queues a message to the channels of a monitor, or to one channel.
func (watcher *Watcher) Test(ctx context.Context, item store.Monitor, channels []int64) error {
	message := notify.Message{Kind: notify.KindTest, Summary: "This is a test. If you can read it, the channel works."}
	watcher.complete(&message, item)
	if err := watcher.Store.Write(ctx, func(tx *store.Tx) error { return Queue(tx, item.ID, channels, message) }); err != nil {
		return err
	}
	if watcher.Queued != nil {
		watcher.Queued()
	}
	return nil
}

const (
	longMute    = 60 * 24 * time.Hour
	qualityDays = 90
)

// Quality lists the monitors that help nobody. Names are for a person.
type Quality struct {
	NoChannel, LongMuted, AlwaysAlarming, NeverFired []store.Monitor
}

// Count is the number of problems.
func (quality Quality) Count() int {
	return len(quality.NoChannel) + len(quality.LongMuted) + len(quality.AlwaysAlarming) + len(quality.NeverFired)
}

// Judge looks at the history of the monitors.
func Judge(monitors []store.Monitor, states []store.MonitorState, now time.Time) Quality {
	since := now.AddDate(0, 0, -qualityDays)
	changes, alarmed := map[int64]int{}, map[int64]bool{}
	for _, state := range states {
		if state.At.After(since) {
			changes[state.MonitorID]++
		}
		if state.State == store.MonitorAlarm || state.State == store.MonitorWarning {
			alarmed[state.MonitorID] = true
		}
	}
	var result Quality
	for _, item := range monitors {
		if !item.Enabled {
			continue
		}
		old := item.CreatedAt.Before(since)
		if len(item.Channels) == 0 {
			result.NoChannel = append(result.NoChannel, item)
		}
		if !item.MutedAt.IsZero() && now.Sub(item.MutedAt) > longMute {
			result.LongMuted = append(result.LongMuted, item)
		}
		if old && item.State == store.MonitorAlarm && changes[item.ID] == 0 {
			result.AlwaysAlarming = append(result.AlwaysAlarming, item)
		}
		if old && !alarmed[item.ID] {
			result.NeverFired = append(result.NeverFired, item)
		}
	}
	return result
}
