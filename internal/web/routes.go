package web

import (
	"io"
	"net/http"
	"slices"

	"github.com/sametsenturka/kubehunt/internal/auth"
)

// routeTable is the only list of addresses. Each one names the permission that
// it needs, and each write names the audit action that it records.
func (console *console) routeTable() []route {
	const get, post = http.MethodGet, http.MethodPost
	routes := []route{
		{get, "/healthz", auth.Public, "", (*visit).handleHealth},
		{get, "/login", auth.Public, "", (*visit).handleLoginPage},
		{post, "/login", auth.Public, "session.login", (*visit).handleLogin},
		{get, "/login/oidc", auth.Public, "", (*visit).handleProviderStart},
		{get, "/login/callback", auth.Public, "", (*visit).handleProviderAnswer},
		{post, "/logout", auth.SignedIn, "session.logout", (*visit).handleLogout},
		{get, "/account/password", auth.SignedIn, "", (*visit).handlePasswordPage},
		{post, "/account/password", auth.SignedIn, "user.password", (*visit).handleChangePassword},

		{get, "/{$}", auth.View, "", (*visit).handleOverview},
		{get, "/widgets/{widget}", auth.View, "", (*visit).handleOverviewWidget},
		{get, "/status.json", auth.View, "", (*visit).handleStatus},
		{get, "/search.json", auth.View, "", (*visit).handleSearch},
		{post, "/expected", auth.Triage, "measurement.expect", (*visit).handleMarkExpected},

		{get, "/findings", auth.View, "", (*visit).handleFindings},
		{get, "/findings.json", auth.View, "", (*visit).handleFindingsJSON},
		{get, "/findings.csv", auth.View, "", (*visit).handleFindingsCSV},
		{get, "/findings.sarif", auth.View, "", (*visit).handleFindingsSARIF},
		{get, "/findings/report", auth.View, "", (*visit).handleFindingsReport},
		{get, "/findings/suggest", auth.View, "", (*visit).handleSuggest},
		{post, "/views", auth.View, "view.create", (*visit).handleSaveView},
		{post, "/views/{id}/delete", auth.View, "view.delete", (*visit).handleDeleteView},

		{get, "/findings/change", auth.Triage, "", (*visit).handleChangePage},
		{post, "/findings/triage", auth.Triage, "finding.triage", (*visit).handleTriage},
		{post, "/findings/undo/{id}", auth.Triage, "finding.undo", (*visit).handleUndo},
		{get, "/inbox", auth.View, "", (*visit).handleInbox},

		{get, "/cases", auth.View, "", (*visit).handleCases},
		{post, "/cases", auth.Triage, "case.create", (*visit).handleOpenCase},
		{get, "/cases/new", auth.Triage, "", (*visit).handleNewCase},
		{post, "/cases/add", auth.Triage, "case.findings", (*visit).handleAddToCase},
		{get, "/cases/{id}", auth.View, "", (*visit).handleCase},
		{post, "/cases/{id}", auth.Triage, "case.update", (*visit).handleChangeCase},
		{post, "/cases/{id}/notes", auth.Triage, "case.note", (*visit).handleCaseNote},
		{post, "/cases/{id}/tasks", auth.Triage, "case.task", (*visit).handleAddTask},
		{post, "/cases/{id}/tasks/{task}", auth.Triage, "case.task", (*visit).handleChangeTask},
		{post, "/cases/{id}/plan", auth.Triage, "case.plan", (*visit).handleAddPlan},
		{post, "/cases/{id}/findings/remove", auth.Triage, "case.findings", (*visit).handleRemoveFinding},
		{post, "/cases/{id}/assets", auth.Triage, "case.assets", (*visit).handleCaseAsset},
		{get, "/plans", auth.Configure, "", (*visit).handlePlans},
		{post, "/plans", auth.Configure, "plan.create", (*visit).handleSavePlan},
		{get, "/plans/new", auth.Configure, "", (*visit).handlePlan},
		{get, "/plans/{id}", auth.Configure, "", (*visit).handlePlan},
		{post, "/plans/{id}", auth.Configure, "plan.update", (*visit).handleSavePlan},
		{post, "/plans/{id}/delete", auth.Configure, "plan.delete", (*visit).handleDeletePlan},

		{get, "/automation", auth.Configure, "", (*visit).handleAutomation},
		{post, "/automation", auth.Configure, "automation.create", (*visit).handleSaveRule},
		{post, "/automation/preview", auth.Configure, "automation.preview", (*visit).handlePreviewRule},
		{post, "/automation/order", auth.Configure, "automation.order", (*visit).handleOrderRules},
		{get, "/automation/new", auth.Configure, "", (*visit).handleRule},
		{get, "/automation/{id}", auth.Configure, "", (*visit).handleRule},
		{post, "/automation/{id}", auth.Configure, "automation.update", (*visit).handleSaveRule},
		{post, "/automation/{id}/enable", auth.Configure, "automation.update", (*visit).handleEnableRule},
		{post, "/automation/{id}/delete", auth.Configure, "automation.delete", (*visit).handleDeleteRule},

		{get, "/monitors", auth.View, "", (*visit).handleMonitors},
		{post, "/monitors", auth.Configure, "monitor.create", (*visit).handleSaveMonitor},
		{post, "/monitors/preview", auth.Configure, "monitor.preview", (*visit).handlePreviewMonitor},
		{get, "/monitors/new", auth.Configure, "", (*visit).handleMonitorForm},
		{get, "/monitors/quality", auth.View, "", (*visit).handleMonitorQuality},
		{get, "/monitors/{id}", auth.View, "", (*visit).handleMonitor},
		{post, "/monitors/{id}", auth.Configure, "monitor.update", (*visit).handleSaveMonitor},
		{get, "/monitors/{id}/edit", auth.Configure, "", (*visit).handleMonitorForm},
		{post, "/monitors/{id}/enable", auth.Configure, "monitor.update", (*visit).handleEnableMonitor},
		{post, "/monitors/{id}/mute", auth.Configure, "monitor.mute", (*visit).handleMuteMonitor},
		{post, "/monitors/{id}/test", auth.Configure, "monitor.test", (*visit).handleTestMonitor},
		{post, "/monitors/{id}/delete", auth.Configure, "monitor.delete", (*visit).handleDeleteMonitor},
		{post, "/monitors/messages/{id}/retry", auth.Configure, "notification.retry", (*visit).handleRetryNotification},
		{get, "/downtimes", auth.View, "", (*visit).handleDowntimes},
		{post, "/downtimes", auth.Configure, "downtime.create", (*visit).handleSaveDowntime},
		{post, "/downtimes/{id}/delete", auth.Configure, "downtime.delete", (*visit).handleDeleteDowntime},

		{get, "/catalog", auth.View, "", (*visit).handleCatalog},
		{get, "/catalog/suggest", auth.View, "", (*visit).handleAssetSuggest},
		{get, "/catalog/{id}", auth.View, "", (*visit).handleAsset},
		{post, "/catalog/{id}/owner", auth.Triage, "asset.own", (*visit).handleSetOwner},
		{get, "/teams", auth.View, "", (*visit).handleTeams},
		{get, "/teams/widgets/{widget}", auth.View, "", (*visit).handleTeamsWidget},
		{get, "/asset-risk", auth.View, "", (*visit).handleAssetRisk},
		{post, "/asset-risk/{id}/decision", auth.Triage, "asset.decide", (*visit).handleDecideAsset},
		{get, "/rules", auth.View, "", (*visit).handleRules},
		{post, "/rules", auth.Triage, "rule.create", (*visit).handleSaveCustomRule},
		{get, "/rules/new", auth.Triage, "", (*visit).handleRuleForm},
		{post, "/rules/try", auth.Triage, "rule.try", (*visit).handleTryRule},
		{get, "/rules/export", auth.View, "", (*visit).handleExportRules},
		{post, "/rules/import", auth.Triage, "rule.import", (*visit).handleImportRules},
		{get, "/rules/{id}", auth.View, "", (*visit).handleRulePage},
		{post, "/rules/{id}", auth.Triage, "rule.update", (*visit).handleSaveCustomRule},
		{get, "/rules/{id}/edit", auth.Triage, "", (*visit).handleRuleForm},
		{get, "/rules/{id}/compare", auth.View, "", (*visit).handleCompareRule},
		{get, "/rules/{id}/file", auth.View, "", (*visit).handleRuleFile},
		{post, "/rules/{id}/state", auth.Configure, "rule.state", (*visit).handleRuleState},
		{post, "/rules/{id}/restore", auth.Triage, "rule.update", (*visit).handleRestoreRule},
		{post, "/rules/{id}/delete", auth.Configure, "rule.delete", (*visit).handleDeleteCustomRule},
		{get, "/attack", auth.View, "", (*visit).handleAttack},
		{get, "/attack/layer.json", auth.View, "", (*visit).handleAttackLayer},
		{get, "/compliance", auth.View, "", (*visit).handleCompliance},
		{get, "/compliance/{id}", auth.View, "", (*visit).handleFramework},
		{get, "/compliance/{id}/controls.csv", auth.View, "", (*visit).handleFrameworkCSV},
		{get, "/compliance/{id}/report", auth.View, "", (*visit).handleFrameworkReport},
		{get, "/targets", auth.View, "", (*visit).handleTargets},
		{get, "/targets/policy", auth.View, "", (*visit).handlePolicy},
		{post, "/targets/policy", auth.Configure, "target.policy", (*visit).handleSavePolicy},
		{post, "/targets/goals", auth.Configure, "target.create", (*visit).handleSaveGoal},
		{get, "/targets/goals/{id}", auth.View, "", (*visit).handleGoal},
		{post, "/targets/goals/{id}", auth.Configure, "target.update", (*visit).handleSaveGoal},
		{post, "/targets/goals/{id}/delete", auth.Configure, "target.delete", (*visit).handleDeleteGoal},

		{get, "/dashboards", auth.View, "", (*visit).handleBoards},
		{post, "/dashboards", auth.View, "dashboard.create", (*visit).handleCreateBoard},
		{get, "/dashboards/rotate", auth.View, "", (*visit).handleRotation},
		{post, "/dashboards/preview", auth.View, "dashboard.preview", (*visit).handlePreview},
		{post, "/dashboards/widgets", auth.View, "dashboard.update", (*visit).handleAddWidget},
		{get, "/dashboards/{id}", auth.View, "", (*visit).handleBoard},
		{post, "/dashboards/{id}", auth.View, "dashboard.update", (*visit).handleSaveBoard},
		{get, "/dashboards/{id}/edit", auth.View, "", (*visit).handleEditor},
		{get, "/dashboards/{id}/export", auth.View, "", (*visit).handleExportBoard},
		{get, "/dashboards/{id}/report", auth.View, "", (*visit).handleBoardReport},
		{get, "/dashboards/{id}/widgets/{widget}", auth.View, "", (*visit).handleWidget},
		{post, "/dashboards/{id}/restore", auth.View, "dashboard.restore", (*visit).handleRestoreBoard},
		{post, "/dashboards/{id}/favorite", auth.View, "dashboard.favorite", (*visit).handleFavorite},
		{post, "/dashboards/{id}/delete", auth.View, "dashboard.delete", (*visit).handleDeleteBoard},

		{get, "/reports", auth.Report, "", (*visit).handleReports},
		{post, "/reports", auth.Report, "report.create", (*visit).handleSaveReport},
		{get, "/reports/new", auth.Report, "", (*visit).handleReportForm},
		{get, "/reports/{id}", auth.Report, "", (*visit).handleReportForm},
		{post, "/reports/{id}", auth.Report, "report.update", (*visit).handleSaveReport},
		{post, "/reports/{id}/enable", auth.Report, "report.update", (*visit).handleEnableReport},
		{post, "/reports/{id}/run", auth.Report, "report.start", (*visit).handleRunReport},
		{post, "/reports/{id}/delete", auth.Report, "report.delete", (*visit).handleDeleteReport},
		{get, "/reports/files/{id}", auth.Report, "", (*visit).handleReportFile},

		{get, "/changes", auth.View, "", (*visit).handleChanges},
		{get, "/scans", auth.View, "", (*visit).handleScans},
		{get, "/scans/compare", auth.View, "", (*visit).handleCompareScans},
		{get, "/scans/{id}", auth.View, "", (*visit).handleScanPage},
		{post, "/scan", auth.Scan, "scan.start", (*visit).handleScan},

		{post, "/ai/analyze", auth.Scan, "ai.analyze", (*visit).handleAnalyze},
		{post, "/ai/verify", auth.Scan, "path.verify", (*visit).handleVerify},
		{post, "/paths/verify", auth.Scan, "path.verify", (*visit).handleVerify},
		{get, "/workflows", auth.Scan, "", (*visit).handleWorkflows},
		{get, "/workflows/snapshot", auth.Scan, "", (*visit).handleWorkflowSnapshot},
		{get, "/workflows/status", auth.Scan, "", (*visit).handleWorkflowStatus},
		{post, "/workflows/run", auth.Scan, "workflow.run", (*visit).handleWorkflowRun},
		{post, "/workflows/approve", auth.Scan, "workflow.approve", (*visit).handleWorkflowApprove},
		{post, "/workflows/cancel", auth.Scan, "workflow.cancel", (*visit).handleWorkflowCancel},

		{get, "/settings/scans", auth.Administer, "", (*visit).handleSchedules},
		{post, "/settings/scans", auth.Administer, "schedule.create", (*visit).handleCreateSchedule},
		{post, "/settings/scans/{id}/enable", auth.Administer, "schedule.update", (*visit).handleEnableSchedule},
		{post, "/settings/scans/{id}/delete", auth.Administer, "schedule.delete", (*visit).handleDeleteSchedule},
		{get, "/settings/channels", auth.Administer, "", (*visit).handleChannels},
		{post, "/settings/channels", auth.Administer, "channel.create", (*visit).handleSaveChannel},
		{get, "/settings/channels/new", auth.Administer, "", (*visit).handleChannel},
		{get, "/settings/channels/{id}", auth.Administer, "", (*visit).handleChannel},
		{post, "/settings/channels/{id}", auth.Administer, "channel.update", (*visit).handleSaveChannel},
		{post, "/settings/channels/{id}/test", auth.Administer, "channel.test", (*visit).handleTestChannel},
		{post, "/settings/channels/{id}/delete", auth.Administer, "channel.delete", (*visit).handleDeleteChannel},
		{get, ownersPath, auth.Administer, "", (*visit).handleOwners},
		{post, ownersPath, auth.Administer, "ownership.upload", (*visit).handleUploadOwners},
		{post, ownersPath + "/labels", auth.Administer, "ownership.labels", (*visit).handleOwnerLabels},
		{post, ownersPath + "/remove", auth.Administer, "ownership.remove", (*visit).handleRemoveOwners},
		{get, ownersPath + "/{id}", auth.Administer, "", (*visit).handlePreviewOwners},
		{get, ownersPath + "/{id}/file", auth.Administer, "", (*visit).handleOwnersFile},
		{post, ownersPath + "/{id}/apply", auth.Administer, "ownership.apply", (*visit).handleApplyOwners},
		{get, "/settings/frameworks", auth.Administer, "", (*visit).handleFrameworks},
		{post, "/settings/frameworks", auth.Administer, "framework.create", (*visit).handleSaveFramework},
		{get, "/settings/frameworks/new", auth.Administer, "", (*visit).handleFrameworkForm},
		{get, "/settings/frameworks/{id}", auth.Administer, "", (*visit).handleFrameworkForm},
		{post, "/settings/frameworks/{id}", auth.Administer, "framework.update", (*visit).handleSaveFramework},
		{post, "/settings/frameworks/{id}/delete", auth.Administer, "framework.delete", (*visit).handleDeleteFramework},
		{get, "/settings/reports", auth.Administer, "", (*visit).handleDelivery},
		{post, "/settings/reports", auth.Administer, "report.delivery", (*visit).handleSaveDelivery},
		{get, "/settings/users", auth.Administer, "", (*visit).handleUsers},
		{post, "/settings/users", auth.Administer, "user.create", (*visit).handleCreateUser},
		{post, "/settings/users/{id}", auth.Administer, "user.update", (*visit).handleUpdateUser},
		{post, "/settings/users/{id}/delete", auth.Administer, "user.delete", (*visit).handleDeleteUser},
		{post, "/settings/users/{id}/sign-out", auth.Administer, "user.sign_out", (*visit).handleSignOutUser},
		{post, "/settings/users/{id}/password", auth.Administer, "user.password", (*visit).handleResetPassword},
		{post, "/settings/groups", auth.Administer, "group.create", (*visit).handleAddGroup},
		{post, "/settings/groups/{id}/delete", auth.Administer, "group.delete", (*visit).handleDeleteGroup},
		{post, "/settings/teams", auth.Administer, "team.update", (*visit).handleSaveTeam},
		{post, "/settings/teams/{id}/delete", auth.Administer, "team.delete", (*visit).handleDeleteTeam},
		{get, "/settings/keys", auth.View, "", (*visit).handleKeys},
		{post, "/settings/keys", auth.View, "api_key.create", (*visit).handleCreateKey},
		{post, "/settings/keys/{id}/revoke", auth.View, "api_key.revoke", (*visit).handleRevokeKey},
		{get, "/settings/audit", auth.Audit, "", (*visit).handleAudit},
		{get, "/settings/audit.csv", auth.Audit, "", (*visit).handleAuditCSV},
		{get, "/settings/retention", auth.Administer, "", (*visit).handleRetention},
		{post, "/settings/retention", auth.Administer, "retention.update", (*visit).handleSaveRetention},

		{get, "/metrics", auth.View, "", (*visit).handleMetrics},
	}
	for path := range resultPages {
		routes = append(routes, route{get, path, auth.View, "", (*visit).handleResult})
	}
	for _, item := range slices.Concat(apiRoutes, workRoutes, caseRoutes, monitorRoutes, reportRoutes, complianceRoutes, attackRoutes, assetRiskRoutes, catalogRoutes, ruleRoutes) {
		item.pattern = apiPrefix + item.pattern
		if item.method == post {
			item.handle = once(item.handle)
		}
		routes = append(routes, item)
	}
	return routes
}

func (visit *visit) handleHealth() error {
	visit.w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(visit.w, "ok\n")
	return nil
}
