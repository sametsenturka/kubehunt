package web

import (
	"net/http"
	"strconv"

	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// reportRoutes are the addresses for scheduled reports and their files.
var reportRoutes = []route{
	{http.MethodGet, "reports", auth.Report, "", (*visit).apiReports},
	{http.MethodPost, "reports", auth.Report, "report.create", (*visit).apiCreateReport},
	{http.MethodGet, "reports/{id}", auth.Report, "", (*visit).apiReport},
	{http.MethodPut, "reports/{id}", auth.Report, "report.update", (*visit).apiUpdateReport},
	{http.MethodDelete, "reports/{id}", auth.Report, "report.delete", (*visit).apiDeleteReport},
	{http.MethodPost, "reports/{id}/run", auth.Report, "report.start", (*visit).apiRunReport},
	{http.MethodGet, "reports/files", auth.Report, "", (*visit).apiReportFiles},
	{http.MethodGet, "reports/files/{id}", auth.Report, "", (*visit).apiReportFile},
	{http.MethodGet, "reports/delivery", auth.Administer, "", (*visit).apiDelivery},
	{http.MethodPut, "reports/delivery", auth.Administer, "report.delivery", (*visit).apiSaveDelivery},
}

func (visit *visit) apiReports() error {
	if err := visit.known(); err != nil {
		return err
	}
	items, err := visit.database.Reports(visit.ctx(), visit.reportFilter())
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, list{Data: items})
}

func (visit *visit) apiReport() error {
	if err := visit.known(); err != nil {
		return err
	}
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	return visit.sendReport(http.StatusOK, id)
}

func (visit *visit) sendReport(status int, id int64) error {
	item, err := visit.report(id)
	if err != nil {
		return err
	}
	visit.w.Header().Set("ETag", etag(item.Version))
	return visit.json(status, item)
}

func (visit *visit) sentReport() (store.Report, error) {
	var sent struct {
		Name       string   `json:"name"`
		Source     string   `json:"source"`
		Dashboard  string   `json:"dashboard"`
		Query      string   `json:"query"`
		Format     string   `json:"format"`
		Paper      string   `json:"paper"`
		Expression string   `json:"expression"`
		Timezone   string   `json:"timezone"`
		Channel    int64    `json:"channel_id"`
		Recipients []string `json:"recipients"`
		Enabled    *bool    `json:"enabled"`
	}
	err := visit.body(&sent)
	return store.Report{Name: sent.Name, Source: sent.Source, Dashboard: sent.Dashboard, Query: sent.Query, Format: sent.Format, Paper: sent.Paper, Expression: sent.Expression, Timezone: sent.Timezone, Channel: sent.Channel, Recipients: sent.Recipients, Enabled: sent.Enabled == nil || *sent.Enabled}, err
}

func (visit *visit) apiCreateReport() error {
	item, err := visit.sentReport()
	if err != nil {
		return err
	}
	id, err := visit.saveReport(&item)
	if err != nil {
		return err
	}
	visit.w.Header().Set("Location", apiPrefix+"reports/"+strconv.FormatInt(id, 10))
	return visit.sendReport(http.StatusCreated, id)
}

func (visit *visit) apiUpdateReport() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	existing, err := visit.report(id)
	if err != nil {
		return err
	}
	version, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	item, err := visit.sentReport()
	if err != nil {
		return err
	}
	item.ID, item.Version, item.OwnerID, item.Owner = id, version, existing.OwnerID, existing.Owner
	if _, err := visit.saveReport(&item); err != nil {
		return err
	}
	return visit.sendReport(http.StatusOK, id)
}

func (visit *visit) apiDeleteReport() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	version, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	if err := visit.deleteReport(id, version); err != nil {
		return err
	}
	visit.w.WriteHeader(http.StatusNoContent)
	return nil
}

func (visit *visit) apiRunReport() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	if err := visit.runNow(id); err != nil {
		return err
	}
	return visit.sendReport(http.StatusAccepted, id)
}

func (visit *visit) apiReportFiles() error {
	if err := visit.known("report", "limit", "cursor"); err != nil {
		return err
	}
	size, err := visit.pageSize()
	if err != nil {
		return err
	}
	filter := visit.reportFilter()
	filter.Limit = size + 1
	if text := visit.r.URL.Query().Get("report"); text != "" {
		if filter.Report, err = strconv.ParseInt(text, 10, 64); err != nil || filter.Report < 1 {
			return refuse(http.StatusBadRequest, "The report is a number.")
		}
	}
	if filter.Before, err = visit.numberCursor(); err != nil {
		return err
	}
	items, err := visit.database.ReportFiles(visit.ctx(), filter)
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

func (visit *visit) apiDelivery() error {
	if err := visit.known(); err != nil {
		return err
	}
	delivery, err := visit.database.Delivery(visit.ctx())
	if err != nil {
		return err
	}
	if delivery.Domains == nil {
		delivery.Domains = []string{}
	}
	return visit.json(http.StatusOK, delivery)
}

func (visit *visit) apiSaveDelivery() error {
	var sent store.Delivery
	if err := visit.body(&sent); err != nil {
		return err
	}
	delivery, err := visit.saveDelivery(sent.Domains)
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, delivery)
}

func (visit *visit) apiReportFile() error {
	if err := visit.known(); err != nil {
		return err
	}
	return visit.handleReportFile()
}
