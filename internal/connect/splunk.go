package connect

import (
	"encoding/xml"
	"fmt"
	"strings"
)

// search is ready to use in Splunk. Each finding counts with its newest event.
type search struct{ name, description, text string }

const newest = " | dedup finding_id sortby -_time | search state!=resolved muted=false"

func (config Config) searches() []search {
	base := `sourcetype="` + splunkType + `"`
	if config.Index != "" {
		base = `index="` + config.Index + `" ` + base
	}
	return []search{
		{"New critical findings", "Critical findings that appeared or came back.", base + ` (event=opened OR event=reopened) working_severity=critical | table _time cluster object title rule risk url`},
		{"Open findings by severity", "What is open now.", base + newest + ` | stats count by working_severity`},
		{"Known exploited vulnerabilities", "Open vulnerabilities that attackers use already.", base + newest + ` | search known_exploited=true | table cluster object cve package package_version fixed_version epss url`},
		{"Open findings by team", "Who has the most work.", base + newest + ` | stats count, max(risk) as highest_risk by team | sort - count`},
		{"Opened and resolved each day", "Whether the work keeps up with new problems.", base + ` (event=opened OR event=reopened OR event=resolved) | timechart span=1d count by event`},
	}
}

// SavedSearches returns a savedsearches.conf for an app of Splunk. No search
// runs by itself until somebody gives it a schedule.
func SavedSearches(config Config) []byte {
	var output strings.Builder
	output.WriteString("# Searches for the findings that KubeHunt sends. Put this file in the folder\n# local of an app, and then restart Splunk.\n")
	for _, item := range config.searches() {
		fmt.Fprintf(&output, "\n[KubeHunt - %s]\ndescription = %s\nsearch = %s\ndispatch.earliest_time = -30d@d\ndispatch.latest_time = now\nenableSched = 0\n", item.name, item.description, item.text)
	}
	return []byte(output.String())
}

// Dashboard returns the source of a classic dashboard of Splunk.
func Dashboard(config Config) []byte {
	escape := func(text string) string {
		var output strings.Builder
		_ = xml.EscapeText(&output, []byte(text)) // A builder never fails.
		return output.String()
	}
	panel := func(item search, body string) string {
		return fmt.Sprintf("    <panel>\n      <title>%s</title>\n      %s\n    </panel>\n", escape(item.name), fmt.Sprintf(body, escape(item.text)))
	}
	const (
		time  = "<earliest>$period.earliest$</earliest><latest>$period.latest$</latest>"
		chart = "<chart><search><query>%s</query>" + time + "</search>"
		table = "<table><search><query>%s</query>" + time + `</search><option name="count">10</option></table>`
	)
	kind := func(name, more string) string {
		return chart + `<option name="charting.chart">` + name + "</option>" + more + "</chart>"
	}
	colors := `<option name="charting.fieldColors">{"critical":0xB3261E,"high":0xD9730D,"medium":0xC79A00,"low":0x3B78C3,"info":0x7A7F87}</option>`
	all := config.searches()
	return []byte(`<form version="1.1">
  <label>KubeHunt findings</label>
  <description>Findings that KubeHunt sends to Splunk.</description>
  <fieldset submitButton="false">
    <input type="time" token="period"><label>Time</label><default><earliest>-30d@d</earliest><latest>now</latest></default></input>
  </fieldset>
  <row>
` + panel(all[1], kind("pie", colors)) + panel(all[4], kind("column", "")) + `  </row>
  <row>
` + panel(all[0], table) + `  </row>
  <row>
` + panel(all[2], table) + panel(all[3], table) + `  </row>
</form>
`)
}
