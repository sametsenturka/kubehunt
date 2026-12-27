package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

// The states of a monitor. A new monitor has none until its first check.
const (
	MonitorNormal  = "normal"
	MonitorWarning = "warning"
	MonitorAlarm   = "alarm"
	MonitorNoData  = "no_data"
)

// The states of a notification.
const (
	NotificationQueued        = "queued"
	NotificationSent          = "sent"
	NotificationUndeliverable = "undeliverable"
)

// Channel is a place that gets notifications.
type Channel struct {
	ID        int64           `json:"id"`
	Name      string          `json:"name"`
	Kind      string          `json:"kind"`
	Config    json.RawMessage `json:"config"`
	Enabled   bool            `json:"enabled"`
	Version   int             `json:"version"`
	CreatedBy string          `json:"created_by"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
	// Monitors counts the monitors that use the channel.
	Monitors int `json:"monitors"`
}

const channelColumns = `SELECT id, name, kind, config, enabled, version, created_by, created_at, updated_at, (SELECT COUNT(*) FROM monitor_channels WHERE channel_id = id) FROM channels`

func scanChannel(channels *[]Channel) func(*sql.Rows) error {
	return func(rows *sql.Rows) error {
		var item Channel
		var config string
		err := rows.Scan(&item.ID, &item.Name, &item.Kind, &config, &item.Enabled, &item.Version, &item.CreatedBy, instant{&item.CreatedAt}, instant{&item.UpdatedAt}, &item.Monitors)
		item.Config = json.RawMessage(config)
		*channels = append(*channels, item)
		return err
	}
}

func only[T any](items []T, err error) (T, error) {
	var none T
	if err != nil {
		return none, err
	}
	if len(items) == 0 {
		return none, ErrNotFound
	}
	return items[0], nil
}

func (store *Store) Channels(ctx context.Context) ([]Channel, error) {
	channels := []Channel{}
	return channels, store.query(ctx, scanChannel(&channels), channelColumns+` ORDER BY name`)
}

func (store *Store) Channel(ctx context.Context, id int64) (Channel, error) {
	var channels []Channel
	err := store.query(ctx, scanChannel(&channels), channelColumns+` WHERE id = ?`, id)
	return only(channels, err)
}

func (tx *Tx) Channels() ([]Channel, error) {
	var channels []Channel
	return channels, tx.query(scanChannel(&channels), channelColumns+` ORDER BY name`)
}

func (tx *Tx) CreateChannel(item Channel) (int64, error) {
	return tx.insert(`INSERT INTO channels (name, kind, config, enabled, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		item.Name, item.Kind, string(item.Config), item.Enabled, item.CreatedBy, millis(tx.Now), millis(tx.Now))
}

func (tx *Tx) UpdateChannel(item Channel) error {
	return expect(tx.changed(`UPDATE channels SET name = ?, config = ?, enabled = ?, updated_at = ?, version = version + 1 WHERE id = ? AND version = ?`, item.Name, string(item.Config), item.Enabled, millis(tx.Now), item.ID, item.Version))
}

// expect turns a change of no row into a conflict.
func expect(count int64, err error) error {
	if err == nil && count == 0 {
		return ErrConflict
	}
	return err
}

func (tx *Tx) DeleteChannel(id int64) error {
	count, err := tx.changed(`DELETE FROM channels WHERE id = ?`, id)
	if err == nil && count == 0 {
		return ErrNotFound
	}
	return err
}

// Monitor watches a measurement and tells its channels when the state changes.
type Monitor struct {
	ID       int64           `json:"id"`
	Key      string          `json:"key"`
	Name     string          `json:"name"`
	Kind     string          `json:"kind"`
	Query    string          `json:"query"`
	Config   json.RawMessage `json:"config"`
	Message  string          `json:"message"`
	Owner    string          `json:"owner"`
	Enabled  bool            `json:"enabled"`
	Version  int             `json:"version"`
	Channels []int64         `json:"channel_ids"`

	MutedAt time.Time `json:"muted_at,omitzero"`
	MutedBy string    `json:"muted_by,omitempty"`

	State      string    `json:"state"`
	StateSince time.Time `json:"state_since,omitzero"`
	// Value is nil if there is nothing to measure.
	Value   *float64 `json:"value"`
	Summary string   `json:"summary"`
	// Told is the state that the channels know.
	Told      string          `json:"-"`
	ToldAt    time.Time       `json:"last_notified_at,omitzero"`
	Progress  json.RawMessage `json:"-"`
	CheckedAt time.Time       `json:"checked_at,omitzero"`

	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

const monitorColumns = `SELECT id, key, name, kind, query, config, message, owner, enabled, version, (SELECT json_group_array(channel_id) FROM monitor_channels WHERE monitor_id = id), muted_at, muted_by, state, state_since, value, summary, told, told_at, progress, checked_at, created_by, created_at, updated_at FROM monitors`

func scanMonitor(monitors *[]Monitor) func(*sql.Rows) error {
	return func(rows *sql.Rows) error {
		var item Monitor
		var config, progress string
		err := rows.Scan(&item.ID, &item.Key, &item.Name, &item.Kind, &item.Query, &config, &item.Message, &item.Owner, &item.Enabled, &item.Version, document{&item.Channels}, instant{&item.MutedAt}, &item.MutedBy, &item.State, instant{&item.StateSince}, &item.Value, &item.Summary, &item.Told, instant{&item.ToldAt}, &progress, instant{&item.CheckedAt}, &item.CreatedBy, instant{&item.CreatedAt}, instant{&item.UpdatedAt})
		item.Config, item.Progress = json.RawMessage(config), json.RawMessage(progress)
		*monitors = append(*monitors, item)
		return err
	}
}

func (store *Store) Monitors(ctx context.Context) ([]Monitor, error) {
	monitors := []Monitor{}
	return monitors, store.query(ctx, scanMonitor(&monitors), monitorColumns+` ORDER BY CASE state WHEN 'alarm' THEN 0 WHEN 'warning' THEN 1 WHEN 'no_data' THEN 2 ELSE 3 END, name, id`)
}

func (store *Store) Monitor(ctx context.Context, id int64) (Monitor, error) {
	var monitors []Monitor
	err := store.query(ctx, scanMonitor(&monitors), monitorColumns+` WHERE id = ?`, id)
	return only(monitors, err)
}

func (tx *Tx) Monitor(id int64) (Monitor, error) {
	var monitors []Monitor
	err := tx.query(scanMonitor(&monitors), monitorColumns+` WHERE id = ?`, id)
	return only(monitors, err)
}

func (tx *Tx) setMonitorChannels(id int64, channels []int64) error {
	if err := tx.exec(`DELETE FROM monitor_channels WHERE monitor_id = ?`, id); err != nil {
		return err
	}
	return tx.exec(`INSERT INTO monitor_channels (monitor_id, channel_id) SELECT DISTINCT ?, value FROM json_each(?)`, id, encode(append([]int64{}, channels...)))
}

func (tx *Tx) CreateMonitor(item Monitor) (int64, error) {
	id, err := tx.insert(`INSERT INTO monitors (key, name, kind, query, config, message, owner, enabled, progress, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		item.Key, item.Name, item.Kind, item.Query, string(item.Config), item.Message, item.Owner, item.Enabled, string(item.Progress), item.CreatedBy, millis(tx.Now), millis(tx.Now))
	if err != nil {
		return 0, err
	}
	return id, tx.setMonitorChannels(id, item.Channels)
}

// UpdateMonitor stores what a person set. The next check starts at once.
func (tx *Tx) UpdateMonitor(item Monitor) error {
	if err := expect(tx.changed(`UPDATE monitors SET name = ?, query = ?, config = ?, message = ?, owner = ?, enabled = ?, checked_at = NULL, updated_at = ?, version = version + 1 WHERE id = ? AND version = ?`,
		item.Name, item.Query, string(item.Config), item.Message, item.Owner, item.Enabled, millis(tx.Now), item.ID, item.Version)); err != nil {
		return err
	}
	return tx.setMonitorChannels(item.ID, item.Channels)
}

// MuteMonitor stops the notifications of a monitor, or starts them again.
func (tx *Tx) MuteMonitor(id int64, at time.Time, actor string) error {
	count, err := tx.changed(`UPDATE monitors SET muted_at = ?, muted_by = ?, checked_at = NULL WHERE id = ?`, nullMillis(at), actor, id)
	if err == nil && count == 0 {
		return ErrNotFound
	}
	return err
}

// RestartMonitor forgets the state, for a monitor that was turned off.
func (tx *Tx) RestartMonitor(id int64, progress json.RawMessage) error {
	return tx.exec(`UPDATE monitors SET state = '', state_since = NULL, value = NULL, summary = '', told = '', told_at = NULL, progress = ? WHERE id = ?`, string(progress), id)
}

func (tx *Tx) DeleteMonitor(id int64) error {
	count, err := tx.changed(`DELETE FROM monitors WHERE id = ?`, id)
	if err == nil && count == 0 {
		return ErrNotFound
	}
	return err
}

// SaveCheck stores the result of a check. It fails with ErrConflict if a person
// changed the monitor while the check ran.
func (tx *Tx) SaveCheck(item Monitor, changed bool) error {
	if err := expect(tx.changed(`UPDATE monitors SET state = ?, state_since = ?, value = ?, summary = ?, told = ?, told_at = ?, progress = ?, checked_at = ? WHERE id = ? AND version = ? AND muted_at IS ?`,
		item.State, nullMillis(item.StateSince), item.Value, item.Summary, item.Told, nullMillis(item.ToldAt), string(item.Progress), millis(tx.Now), item.ID, item.Version, nullMillis(item.MutedAt))); err != nil {
		return err
	}
	if !changed {
		return nil
	}
	return tx.exec(`INSERT INTO monitor_states (monitor_id, at, state, value, summary) VALUES (?, ?, ?, ?, ?)`, item.ID, millis(tx.Now), item.State, item.Value, item.Summary)
}

// MonitorState is a moment at which the state of a monitor changed.
type MonitorState struct {
	MonitorID int64     `json:"-"`
	At        time.Time `json:"at"`
	State     string    `json:"state"`
	Value     *float64  `json:"value"`
	Summary   string    `json:"summary"`
}

// MonitorStates returns the changes since a time, and for each monitor the one
// before. They are ordered from old to new. An ID of 0 means every monitor.
func (store *Store) MonitorStates(ctx context.Context, id int64, since time.Time) ([]MonitorState, error) {
	states := []MonitorState{}
	return states, store.query(ctx, func(rows *sql.Rows) error {
		var item MonitorState
		err := rows.Scan(&item.MonitorID, instant{&item.At}, &item.State, &item.Value, &item.Summary)
		states = append(states, item)
		return err
	}, `SELECT monitor_id, at, state, value, summary FROM monitor_states WHERE (? = 0 OR monitor_id = ?) AND (at >= ? OR id IN (SELECT MAX(id) FROM monitor_states WHERE at < ? GROUP BY monitor_id)) ORDER BY id`, id, id, millis(since), millis(since))
}

// Notification is one message to one channel.
type Notification struct {
	ID int64 `json:"id"`
	// Event is the same for every attempt and every channel.
	Event     string `json:"event_id"`
	MonitorID int64  `json:"monitor_id,omitempty"`
	Monitor   string `json:"monitor,omitempty"`
	ChannelID int64  `json:"channel_id"`
	Channel   string `json:"channel"`
	Kind      string `json:"kind"`
	// Message is what the package notify sends.
	Message   json.RawMessage `json:"message"`
	Status    string          `json:"status"`
	Attempts  int             `json:"attempts"`
	NextAt    time.Time       `json:"next_attempt_at,omitzero"`
	Problem   string          `json:"problem,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
	EndedAt   time.Time       `json:"ended_at,omitzero"`
}

const notificationColumns = `SELECT n.id, n.event, COALESCE(n.monitor_id, 0), COALESCE(m.name, ''), n.channel_id, c.name, n.kind, n.message, n.status, n.attempts, n.next_at, n.problem, n.created_at, n.ended_at FROM notifications n JOIN channels c ON c.id = n.channel_id LEFT JOIN monitors m ON m.id = n.monitor_id`

func scanNotification(items *[]Notification) func(*sql.Rows) error {
	return func(rows *sql.Rows) error {
		var item Notification
		var message string
		err := rows.Scan(&item.ID, &item.Event, &item.MonitorID, &item.Monitor, &item.ChannelID, &item.Channel, &item.Kind, &message, &item.Status, &item.Attempts, instant{&item.NextAt}, &item.Problem, instant{&item.CreatedAt}, instant{&item.EndedAt})
		if item.Status != NotificationQueued {
			item.NextAt = time.Time{}
		}
		item.Message = json.RawMessage(message)
		*items = append(*items, item)
		return err
	}
}

// NotificationFilter selects notifications. Empty fields match everything.
type NotificationFilter struct {
	ID, Monitor, Channel int64
	Status               string
	Before               int64
	Limit                int
}

// Notifications returns the newest first.
func (store *Store) Notifications(ctx context.Context, filter NotificationFilter) ([]Notification, error) {
	var conditions conditions
	if filter.ID != 0 {
		conditions.add("n.id = ?", filter.ID)
	}
	if filter.Monitor != 0 {
		conditions.add("n.monitor_id = ?", filter.Monitor)
	}
	if filter.Channel != 0 {
		conditions.add("n.channel_id = ?", filter.Channel)
	}
	if filter.Status != "" {
		conditions.add("n.status = ?", filter.Status)
	}
	if filter.Before != 0 {
		conditions.add("n.id < ?", filter.Before)
	}
	where, arguments := conditions.where()
	items := []Notification{}
	return items, store.query(ctx, scanNotification(&items), notificationColumns+where+` ORDER BY n.id DESC LIMIT ?`, append(arguments, limit(filter.Limit))...)
}

// QueueNotification adds a message for a channel. The same event never gets a
// second row for the same channel.
func (tx *Tx) QueueNotification(item Notification) error {
	var monitor any
	if item.MonitorID != 0 {
		monitor = item.MonitorID
	}
	return tx.exec(`INSERT INTO notifications (event, monitor_id, channel_id, kind, message, next_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`,
		item.Event, monitor, item.ChannelID, item.Kind, string(item.Message), millis(tx.Now), millis(tx.Now))
}

// DueNotifications returns what must be sent now, oldest first. A message waits
// for the older ones of the same monitor and channel, so that a recovery never
// arrives before its alarm.
func (store *Store) DueNotifications(ctx context.Context, now time.Time, count int) ([]Notification, error) {
	var items []Notification
	return items, store.query(ctx, scanNotification(&items), notificationColumns+` WHERE n.status = 'queued' AND n.next_at <= ? AND c.enabled AND NOT EXISTS (SELECT 1 FROM notifications o WHERE o.status = 'queued' AND o.channel_id = n.channel_id AND o.monitor_id = n.monitor_id AND o.id < n.id) ORDER BY n.id LIMIT ?`, millis(now), count)
}

// EndAttempt stores the outcome of one attempt. A zero next time ends the work
// on the notification.
func (tx *Tx) EndAttempt(id int64, problem string, next time.Time) error {
	status, ended := NotificationSent, any(millis(tx.Now))
	switch {
	case problem != "" && next.IsZero():
		status = NotificationUndeliverable
	case problem != "":
		status, ended = NotificationQueued, nil
	}
	if next.IsZero() {
		next = tx.Now
	}
	return tx.exec(`UPDATE notifications SET status = ?, attempts = attempts + 1, problem = ?, next_at = ?, ended_at = ? WHERE id = ?`, status, problem, millis(next), ended, id)
}

// RetryNotification puts a message that nobody got back into the queue.
func (tx *Tx) RetryNotification(id int64) error {
	return expect(tx.changed(`UPDATE notifications SET status = 'queued', attempts = 0, next_at = ?, ended_at = NULL WHERE id = ? AND status = 'undeliverable'`, millis(tx.Now), id))
}

// Downtime holds notifications back for a time, once or again and again.
type Downtime struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	// Scope is all, monitor, cluster, namespace, or team, and Target names it.
	Scope  string    `json:"scope"`
	Target string    `json:"target"`
	Starts time.Time `json:"starts_at"`
	Ends   time.Time `json:"ends_at"`
	// Repeat is empty, daily, or weekly.
	Repeat string `json:"repeat"`
	// Until ends the repetition.
	Until     time.Time `json:"until,omitzero"`
	Timezone  string    `json:"timezone"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

func (store *Store) Downtimes(ctx context.Context) ([]Downtime, error) {
	items := []Downtime{}
	return items, store.query(ctx, func(rows *sql.Rows) error {
		var item Downtime
		err := rows.Scan(&item.ID, &item.Name, &item.Scope, &item.Target, instant{&item.Starts}, instant{&item.Ends}, &item.Repeat, instant{&item.Until}, &item.Timezone, &item.CreatedBy, instant{&item.CreatedAt})
		items = append(items, item)
		return err
	}, `SELECT id, name, scope, target, starts_at, ends_at, repeat, until, timezone, created_by, created_at FROM downtimes ORDER BY starts_at, id`)
}

func (tx *Tx) CreateDowntime(item Downtime) (int64, error) {
	return tx.insert(`INSERT INTO downtimes (name, scope, target, starts_at, ends_at, repeat, until, timezone, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		item.Name, item.Scope, item.Target, millis(item.Starts), millis(item.Ends), item.Repeat, nullMillis(item.Until), item.Timezone, item.CreatedBy, millis(tx.Now))
}

func (tx *Tx) DeleteDowntime(id int64) error {
	count, err := tx.changed(`DELETE FROM downtimes WHERE id = ?`, id)
	if err == nil && count == 0 {
		return ErrNotFound
	}
	return err
}

// Arrival is a scan that opened findings.
type Arrival struct {
	Scan    int64
	Cluster string // The ID.
	Name    string
	At      time.Time
	Count   int
	// First is set for the first scan of a cluster, where everything is new.
	First bool
}

// LastFindingEvent is where a new monitor starts to read.
func (tx *Tx) LastFindingEvent() (int64, error) {
	var id int64
	err := tx.one(`SELECT COALESCE(MAX(id), 0) FROM finding_events`, nil, &id)
	return id, err
}

func (store *Store) LastFindingEvent(ctx context.Context) (int64, error) {
	var id int64
	err := store.one(ctx, `SELECT COALESCE(MAX(id), 0) FROM finding_events`, nil, &id)
	return id, err
}

// Arrivals returns the scans that opened or reopened findings of a selection,
// after an event or a time, oldest first.
func (store *Store) Arrivals(ctx context.Context, selection FindingQuery, after int64, since time.Time) ([]Arrival, error) {
	conditions := selection.conditions()
	conditions.add("e.type IN ('opened', 'reopened') AND e.scan_id IS NOT NULL AND e.id > ? AND e.at >= ?", after, millis(since))
	where, arguments := conditions.where()
	var items []Arrival
	return items, store.query(ctx, func(rows *sql.Rows) error {
		var item Arrival
		err := rows.Scan(&item.Scan, &item.Cluster, &item.Name, instant{&item.At}, &item.Count, &item.First)
		items = append(items, item)
		return err
	}, `SELECT e.scan_id, f.cluster_id, c.name, MAX(e.at), COUNT(*), NOT EXISTS (SELECT 1 FROM scans s WHERE s.cluster_id = f.cluster_id AND s.status = 'succeeded' AND s.id < e.scan_id)`+findingTables+` JOIN finding_events e ON e.finding_id = f.id`+where+` GROUP BY e.scan_id ORDER BY e.scan_id`, arguments...)
}

// ArrivedIn limits a selection to what the scans opened or reopened.
func (selection FindingQuery) ArrivedIn(scans []int64) FindingQuery {
	selection.scans = scans
	return selection
}
