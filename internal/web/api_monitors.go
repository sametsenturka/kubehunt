package web

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/notify"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// monitorRoutes are the addresses for monitors, downtimes, and channels.
var monitorRoutes = []route{
	{http.MethodGet, "monitors", auth.View, "", (*visit).apiMonitors},
	{http.MethodPost, "monitors", auth.Configure, "monitor.create", (*visit).apiCreateMonitor},
	{http.MethodPost, "monitors/preview", auth.Configure, "monitor.preview", (*visit).apiPreviewMonitor},
	{http.MethodGet, "monitors/{id}", auth.View, "", (*visit).apiMonitor},
	{http.MethodPut, "monitors/{id}", auth.Configure, "monitor.update", (*visit).apiUpdateMonitor},
	{http.MethodDelete, "monitors/{id}", auth.Configure, "monitor.delete", (*visit).apiDeleteMonitor},
	{http.MethodPost, "monitors/{id}/mute", auth.Configure, "monitor.mute", (*visit).apiMuteMonitor},
	{http.MethodPost, "monitors/{id}/test", auth.Configure, "monitor.test", (*visit).apiTestMonitor},
	{http.MethodGet, "notifications", auth.View, "", (*visit).apiNotifications},
	{http.MethodGet, "downtimes", auth.View, "", (*visit).apiDowntimes},
	{http.MethodPost, "downtimes", auth.Configure, "downtime.create", (*visit).apiCreateDowntime},
	{http.MethodDelete, "downtimes/{id}", auth.Configure, "downtime.delete", (*visit).apiDeleteDowntime},
	{http.MethodGet, "channels", auth.Administer, "", (*visit).apiChannels},
	{http.MethodPost, "channels", auth.Administer, "channel.create", (*visit).apiCreateChannel},
	{http.MethodGet, "channels/{id}", auth.Administer, "", (*visit).apiChannel},
	{http.MethodPut, "channels/{id}", auth.Administer, "channel.update", (*visit).apiUpdateChannel},
	{http.MethodDelete, "channels/{id}", auth.Administer, "channel.delete", (*visit).apiDeleteChannel},
}

// whole refuses parameters and people who see only a part of the clusters.
func (visit *visit) whole(params ...string) error {
	if err := visit.known(params...); err != nil {
		return err
	}
	return visit.needsEverything()
}

func (visit *visit) apiMonitors() error {
	if err := visit.whole("state"); err != nil {
		return err
	}
	monitors, err := visit.database.Monitors(visit.ctx())
	if err != nil {
		return err
	}
	if state := visit.r.URL.Query().Get("state"); state != "" {
		if _, known := stateLabels[state]; !known {
			return refuse(http.StatusBadRequest, "The state must be normal, warning, alarm, or no_data.")
		}
		monitors = slices.DeleteFunc(monitors, func(item store.Monitor) bool { return item.State != state })
	}
	return visit.json(http.StatusOK, list{Data: monitors})
}

func (visit *visit) apiMonitor() error {
	if err := visit.whole(); err != nil {
		return err
	}
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	return visit.sendMonitor(http.StatusOK, id)
}

func (visit *visit) sendMonitor(status int, id int64) error {
	item, err := visit.database.Monitor(visit.ctx(), id)
	if err != nil {
		return err
	}
	states, err := visit.database.MonitorStates(visit.ctx(), id, visit.now.AddDate(0, 0, -stripDays))
	if err != nil {
		return err
	}
	visit.w.Header().Set("ETag", etag(item.Version))
	return visit.json(status, struct {
		store.Monitor
		States []store.MonitorState `json:"states"`
	}{item, states})
}

func (visit *visit) sentMonitor() (store.Monitor, error) {
	var sent struct {
		Kind     string          `json:"kind"`
		Name     string          `json:"name"`
		Query    string          `json:"query"`
		Config   json.RawMessage `json:"config"`
		Message  string          `json:"message"`
		Owner    string          `json:"owner"`
		Enabled  *bool           `json:"enabled"`
		Channels []int64         `json:"channel_ids"`
	}
	err := visit.body(&sent)
	if len(sent.Config) == 0 {
		sent.Config = json.RawMessage("{}")
	}
	return store.Monitor{Kind: sent.Kind, Name: sent.Name, Query: sent.Query, Config: sent.Config, Message: sent.Message, Owner: sent.Owner, Enabled: sent.Enabled == nil || *sent.Enabled, Channels: sent.Channels}, err
}

func (visit *visit) apiCreateMonitor() error {
	item, err := visit.sentMonitor()
	if err != nil {
		return err
	}
	id, err := visit.saveMonitor(item)
	if err != nil {
		return err
	}
	visit.w.Header().Set("Location", apiPrefix+"monitors/"+strconv.FormatInt(id, 10))
	return visit.sendMonitor(http.StatusCreated, id)
}

func (visit *visit) apiPreviewMonitor() error {
	item, err := visit.sentMonitor()
	if err != nil {
		return err
	}
	preview, err := visit.watcher.Preview(visit.ctx(), item)
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, preview)
}

func (visit *visit) apiUpdateMonitor() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	existing, err := visit.database.Monitor(visit.ctx(), id)
	if err != nil {
		return err
	}
	version, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	item, err := visit.sentMonitor()
	if err != nil {
		return err
	}
	if item.Kind == "" {
		item.Kind = existing.Kind
	}
	item.ID, item.Version = id, version
	if _, err := visit.saveMonitor(item); err != nil {
		return err
	}
	return visit.sendMonitor(http.StatusOK, id)
}

func (visit *visit) apiDeleteMonitor() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	version, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	if err := visit.deleteMonitor(id, version); err != nil {
		return err
	}
	visit.w.WriteHeader(http.StatusNoContent)
	return nil
}

func (visit *visit) apiMuteMonitor() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	var sent struct {
		Muted *bool `json:"muted"`
	}
	if err := visit.body(&sent); err != nil {
		return err
	}
	if sent.Muted == nil {
		return refuse(http.StatusBadRequest, "Say with muted whether the monitor is muted.")
	}
	if err := visit.muteMonitor(id, *sent.Muted); err != nil {
		return err
	}
	return visit.sendMonitor(http.StatusOK, id)
}

func (visit *visit) apiTestMonitor() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	if err := visit.testMonitor(id); err != nil {
		return err
	}
	return visit.sendMonitor(http.StatusAccepted, id)
}

func (visit *visit) apiNotifications() error {
	if err := visit.whole("monitor", "status", "limit", "cursor"); err != nil {
		return err
	}
	values := visit.r.URL.Query()
	size, err := visit.pageSize()
	if err != nil {
		return err
	}
	filter := store.NotificationFilter{Status: values.Get("status"), Limit: size + 1}
	if _, known := messageStates[filter.Status]; !known && filter.Status != "" {
		return refuse(http.StatusBadRequest, "The status must be queued, sent, or undeliverable.")
	}
	if text := values.Get("monitor"); text != "" {
		if filter.Monitor, err = strconv.ParseInt(text, 10, 64); err != nil || filter.Monitor < 1 {
			return refuse(http.StatusBadRequest, "The monitor is a number.")
		}
	}
	if filter.Before, err = visit.numberCursor(); err != nil {
		return err
	}
	items, err := visit.database.Notifications(visit.ctx(), filter)
	if err != nil {
		return err
	}
	answer := list{}
	if len(items) > size {
		items = items[:size]
		answer.Next = strconv.FormatInt(items[size-1].ID, 10)
	}
	answer.Data = items
	return visit.json(http.StatusOK, answer)
}

func (visit *visit) apiDowntimes() error {
	if err := visit.whole(); err != nil {
		return err
	}
	items, err := visit.database.Downtimes(visit.ctx())
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, list{Data: items})
}

func (visit *visit) apiCreateDowntime() error {
	var sent struct {
		Name     string    `json:"name"`
		Scope    string    `json:"scope"`
		Target   string    `json:"target"`
		Starts   time.Time `json:"starts_at"`
		Ends     time.Time `json:"ends_at"`
		Repeat   string    `json:"repeat"`
		Until    time.Time `json:"until"`
		Timezone string    `json:"timezone"`
	}
	if err := visit.body(&sent); err != nil {
		return err
	}
	if sent.Timezone == "" {
		sent.Timezone = visit.zone.String()
	}
	id, err := visit.saveDowntime(store.Downtime{Name: sent.Name, Scope: sent.Scope, Target: sent.Target, Starts: sent.Starts, Ends: sent.Ends, Repeat: sent.Repeat, Until: sent.Until, Timezone: sent.Timezone})
	if err != nil {
		return err
	}
	items, err := visit.database.Downtimes(visit.ctx())
	if err != nil {
		return err
	}
	for _, item := range items {
		if item.ID == id {
			return visit.json(http.StatusCreated, item)
		}
	}
	return store.ErrNotFound
}

func (visit *visit) apiDeleteDowntime() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	if err := visit.deleteDowntime(id); err != nil {
		return err
	}
	visit.w.WriteHeader(http.StatusNoContent)
	return nil
}

func (visit *visit) apiChannels() error {
	if err := visit.whole(); err != nil {
		return err
	}
	items, err := visit.database.Channels(visit.ctx())
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, list{Data: items})
}

func (visit *visit) apiChannel() error {
	if err := visit.whole(); err != nil {
		return err
	}
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	return visit.sendChannel(http.StatusOK, id)
}

func (visit *visit) sendChannel(status int, id int64) error {
	item, err := visit.database.Channel(visit.ctx(), id)
	if err != nil {
		return err
	}
	visit.w.Header().Set("ETag", etag(item.Version))
	return visit.json(status, item)
}

func (visit *visit) sentChannel() (store.Channel, notify.Config, error) {
	var sent struct {
		Name    string        `json:"name"`
		Kind    string        `json:"kind"`
		Config  notify.Config `json:"config"`
		Enabled *bool         `json:"enabled"`
	}
	err := visit.body(&sent)
	return store.Channel{Name: sent.Name, Kind: sent.Kind, Enabled: sent.Enabled == nil || *sent.Enabled}, sent.Config, err
}

func (visit *visit) apiCreateChannel() error {
	item, config, err := visit.sentChannel()
	if err != nil {
		return err
	}
	id, err := visit.saveChannel(item, config)
	if err != nil {
		return err
	}
	visit.w.Header().Set("Location", apiPrefix+"channels/"+strconv.FormatInt(id, 10))
	return visit.sendChannel(http.StatusCreated, id)
}

func (visit *visit) apiUpdateChannel() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	existing, err := visit.database.Channel(visit.ctx(), id)
	if err != nil {
		return err
	}
	version, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	item, config, err := visit.sentChannel()
	if err != nil {
		return err
	}
	if item.Kind != "" && item.Kind != existing.Kind {
		return refuse(http.StatusBadRequest, "The kind of a channel cannot change. Create a new channel.")
	}
	item.ID, item.Kind, item.Version = id, existing.Kind, version
	if _, err := visit.saveChannel(item, config); err != nil {
		return err
	}
	return visit.sendChannel(http.StatusOK, id)
}

func (visit *visit) apiDeleteChannel() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	version, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	if err := visit.deleteChannel(id, version); err != nil {
		return err
	}
	visit.w.WriteHeader(http.StatusNoContent)
	return nil
}
