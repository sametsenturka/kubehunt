package web

import (
	"cmp"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/notify"
	"github.com/sametsenturka/kubehunt/internal/store"
)

type channelKind struct{ Name, Label, Help string }

var channelKinds = []channelKind{
	{notify.Email, "Email", "Sends through your mail server. The connection is always encrypted."},
	{notify.Slack, "Slack", "Uses an incoming webhook of a Slack app. Its address is a secret, so KubeHunt reads it from a variable or a file."},
	{notify.Teams, "Microsoft Teams", "Uses a webhook of the Workflows app in a Teams channel. Its address is a secret, so KubeHunt reads it from a variable or a file."},
	{notify.PagerDuty, "PagerDuty", "Opens an incident for an alarm, and resolves it when the monitor recovers. Use the integration key of an Events API v2 integration."},
	{notify.Webhook, "Webhook", "Sends signed JSON to your own system. The key signs every request, so the receiver can check who sent it."},
}

func findChannelKind(name string) *channelKind {
	index := slices.IndexFunc(channelKinds, func(kind channelKind) bool { return kind.Name == name })
	if index < 0 {
		return nil
	}
	return &channelKinds[index]
}

// target says where a channel leads, without a secret.
func channelTarget(kind string, config notify.Config) string {
	switch kind {
	case notify.Email:
		return strings.Join(config.To, ", ")
	case notify.PagerDuty:
		return "Region " + strings.ToUpper(config.Region)
	}
	return config.URL
}

type channelRow struct {
	store.Channel
	Kind, Target string
}

type channelsView struct {
	framed
	Rows          []channelRow
	Kinds         []channelKind
	Undeliverable []messageRow
	Address       bool
}

func (visit *visit) handleChannels() error {
	channels, err := visit.database.Channels(visit.ctx())
	if err != nil {
		return err
	}
	view := &channelsView{Kinds: channelKinds, Address: visit.watcher.Address != ""}
	for _, item := range channels {
		config, err := notify.ParseConfig(item.Config)
		if err != nil {
			return err
		}
		view.Rows = append(view.Rows, channelRow{item, findChannelKind(item.Kind).Label, channelTarget(item.Kind, config)})
	}
	failed, err := visit.database.Notifications(visit.ctx(), store.NotificationFilter{Status: store.NotificationUndeliverable, Limit: undeliverableShown})
	if err != nil {
		return err
	}
	view.Undeliverable = messageRows(failed)
	return visit.show(page{name: "channels", title: "Channels", description: "Where notifications go. Only administrators choose the targets."}, view)
}

type channelView struct {
	framed
	Item     store.Channel
	Kind     channelKind
	Config   notify.Config
	Secrets  string
	Messages []messageRow
	Problem  string
}

func (visit *visit) handleChannel() error {
	view := &channelView{Item: store.Channel{Kind: visit.r.URL.Query().Get("kind"), Enabled: true}, Config: notify.Config{Port: 587}}
	if visit.r.PathValue("id") != "" {
		id, err := visit.pathID("id")
		if err != nil {
			return err
		}
		if view.Item, err = visit.database.Channel(visit.ctx(), id); err != nil {
			return err
		}
		if view.Config, err = notify.ParseConfig(view.Item.Config); err != nil {
			return err
		}
	} else if findChannelKind(view.Item.Kind) == nil {
		return visit.redirect("/settings/channels", "")
	}
	return visit.showChannel(view)
}

func (visit *visit) showChannel(view *channelView) error {
	view.Kind, view.Secrets = *findChannelKind(view.Item.Kind), visit.queue.Sender.Secrets.Directory
	title := "New channel: " + view.Kind.Label
	if view.Item.ID != 0 {
		title = view.Item.Name
		messages, err := visit.database.Notifications(visit.ctx(), store.NotificationFilter{Channel: view.Item.ID, Limit: monitorMessages})
		if err != nil {
			return err
		}
		view.Messages = messageRows(messages)
	}
	return visit.show(page{name: "channel", menu: "channels", title: title, description: view.Kind.Help}, view)
}

func (visit *visit) handleSaveChannel() error {
	item := store.Channel{Kind: visit.form("kind"), Name: visit.form("name"), Enabled: visit.form("enabled") != "no"}
	if visit.r.PathValue("id") != "" {
		id, err := visit.pathID("id")
		if err != nil {
			return err
		}
		existing, err := visit.database.Channel(visit.ctx(), id)
		if err != nil {
			return err
		}
		item.ID, item.Kind = existing.ID, existing.Kind
		item.Version, _ = strconv.Atoi(visit.form("version"))
	}
	if findChannelKind(item.Kind) == nil {
		return refuse(http.StatusBadRequest, "Choose a kind of channel.")
	}
	config := notify.Config{URL: visit.form("url"), Secret: visit.form("secret"), Region: visit.form("region"), Host: visit.form("host"), Username: visit.form("username"), From: visit.form("from"), To: strings.Fields(strings.ReplaceAll(visit.form("to"), ",", " "))}
	config.Port, _ = strconv.Atoi(visit.form("port"))
	id, err := visit.saveChannel(item, config)
	if status, message, _ := explain(err); err != nil && status < 500 && status != http.StatusConflict {
		return visit.showChannel(&channelView{Item: item, Config: config, Problem: message})
	} else if err != nil {
		return err
	}
	return visit.redirect("/settings/channels/"+strconv.FormatInt(id, 10), "saved")
}

// saveChannel is the only way to store a channel.
func (visit *visit) saveChannel(item store.Channel, config notify.Config) (int64, error) {
	item.Name = strings.TrimSpace(item.Name)
	if item.Name == "" || len(item.Name) > 100 {
		return 0, refuse(http.StatusBadRequest, "Give the channel a name with up to 100 characters.")
	}
	config, err := visit.queue.Sender.Check(item.Kind, config)
	if err != nil {
		return 0, refuse(http.StatusBadRequest, "%s.", capitalize(err.Error()))
	}
	if item.Config, err = json.Marshal(config); err != nil {
		return 0, err
	}
	item.CreatedBy = visit.who.Actor.Name
	id := item.ID
	changes := store.Changes{"name": set(item.Name), "kind": set(item.Kind), "destination": set(cmp.Or(channelTarget(item.Kind, config), config.Host)), "enabled": set(item.Enabled), "version": set(item.Version + 1)}
	return id, visit.changeNamed("channel", func() string { return strconv.FormatInt(id, 10) }, changes, func(tx *store.Tx) error {
		channels, err := tx.Channels()
		if err != nil {
			return err
		}
		if slices.ContainsFunc(channels, func(other store.Channel) bool { return other.ID != item.ID && strings.EqualFold(other.Name, item.Name) }) {
			return refuse(http.StatusBadRequest, "There is already a channel with this name.")
		}
		if item.ID != 0 {
			return tx.UpdateChannel(item)
		}
		id, err = tx.CreateChannel(item)
		return err
	})
}

func (visit *visit) handleTestChannel() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	item, err := visit.database.Channel(visit.ctx(), id)
	if err != nil {
		return err
	}
	if !item.Enabled {
		return refuse(http.StatusConflict, "The channel is off. Turn it on first.")
	}
	if err := visit.record("channel", strconv.FormatInt(id, 10), store.Changes{"name": set(item.Name)}); err != nil {
		return err
	}
	if err := visit.watcher.Test(visit.ctx(), store.Monitor{Name: "KubeHunt"}, []int64{id}); err != nil {
		return err
	}
	return visit.redirect("/settings/channels/"+strconv.FormatInt(id, 10), "tested")
}

// deleteChannel expects a version, or 0 for any.
func (visit *visit) deleteChannel(id int64, version int) error {
	item, err := visit.database.Channel(visit.ctx(), id)
	if err != nil {
		return err
	}
	if version != 0 && version != item.Version {
		return store.ErrConflict
	}
	return visit.change("channel", strconv.FormatInt(id, 10), store.Changes{"name": store.Change{Before: item.Name}}, func(tx *store.Tx) error { return tx.DeleteChannel(id) })
}

func (visit *visit) handleDeleteChannel() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	if err := visit.deleteChannel(id, 0); err != nil {
		return err
	}
	return visit.redirect("/settings/channels", "deleted")
}
