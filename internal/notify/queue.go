package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	queueTick = 10 * time.Second
	atOnce    = 8
)

// waits are the times between the attempts. After the last one, the message is
// undeliverable.
var waits = []time.Duration{time.Minute, 5 * time.Minute, 30 * time.Minute, 2 * time.Hour, 12 * time.Hour}

// Wait returns the time until the next attempt after some failed ones, or false
// if there is no other attempt.
func Wait(failed int) (time.Duration, bool) {
	if failed < 1 || failed > len(waits) {
		return 0, false
	}
	return waits[failed-1], true
}

// Queue sends the stored messages.
type Queue struct {
	Store  *store.Store
	Sender *Sender
	wake   chan struct{}
}

func NewQueue(database *store.Store, sender *Sender) *Queue {
	return &Queue{Store: database, Sender: sender, wake: make(chan struct{}, 1)}
}

// Wake makes the loop look at once.
func (queue *Queue) Wake() {
	select {
	case queue.wake <- struct{}{}:
	default:
	}
}

// Loop sends messages until the context ends.
func (queue *Queue) Loop(ctx context.Context) {
	ticker := time.NewTicker(queueTick)
	defer ticker.Stop()
	for {
		for {
			sent, err := queue.Tick(ctx)
			if err != nil && ctx.Err() == nil {
				slog.Error("cannot send notifications", "error", err)
			}
			if err != nil || sent == 0 {
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-queue.wake:
		}
	}
}

// Tick makes one attempt for some of the messages that are due, and returns how
// many it tried.
func (queue *Queue) Tick(ctx context.Context) (int, error) {
	items, err := queue.Store.DueNotifications(ctx, queue.Store.Now(), atOnce)
	if err != nil || len(items) == 0 {
		return 0, err
	}
	channels, err := queue.Store.Channels(ctx)
	if err != nil {
		return 0, err
	}
	byID := map[int64]store.Channel{}
	for _, channel := range channels {
		byID[channel.ID] = channel
	}
	errs := make([]error, len(items))
	var group sync.WaitGroup
	for index, item := range items {
		group.Go(func() { errs[index] = queue.attempt(ctx, item, byID[item.ChannelID]) })
	}
	group.Wait()
	for _, err := range errs {
		if err != nil {
			return len(items), err
		}
	}
	return len(items), nil
}

func (queue *Queue) attempt(ctx context.Context, item store.Notification, channel store.Channel) error {
	config, err := ParseConfig(channel.Config)
	var message Message
	if err == nil {
		err = json.Unmarshal(item.Message, &message)
	}
	if err == nil {
		err = queue.Sender.Send(ctx, channel.Kind, config, message)
	}
	if err != nil && ctx.Err() != nil {
		return ctx.Err() // KubeHunt stops. The message stays in the queue.
	}
	problem, next := "", time.Time{}
	if err != nil {
		problem = shorten(err.Error(), 500)
		if wait, again := Wait(item.Attempts + 1); again && item.Kind != KindTest {
			next = queue.Store.Now().Add(wait)
		}
	}
	// The outcome of a sent message must be stored even while KubeHunt stops.
	return queue.Store.Write(context.WithoutCancel(ctx), func(tx *store.Tx) error {
		if problem != "" && next.IsZero() && item.Kind != KindTest {
			if err := tx.AddSystemEvent(store.SystemEvent{Type: "notification.undeliverable", Level: "error", Subject: channel.Name, Message: fmt.Sprintf("A notification could not be sent in %d attempts. %s.", item.Attempts+1, problem)}); err != nil {
				return err
			}
		}
		return tx.EndAttempt(item.ID, problem, next)
	})
}
