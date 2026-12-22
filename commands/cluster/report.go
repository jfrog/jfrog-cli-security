package cluster

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jfrog/jfrog-cli-core/v2/utils/coreutils"
	"github.com/jfrog/jfrog-cli-security/utils"
	"github.com/jfrog/jfrog-client-go/utils/log"
	"golang.org/x/term"
)

// ReportSchemaVersion is the schemaVersion of the JSON summary printed on stdout with --format json.
const ReportSchemaVersion = 1

// Upload status values of the JSON summary.
const (
	UploadStatusUploaded = "uploaded"
	UploadStatusFailed   = "failed"
	UploadStatusSkipped  = "skipped"
	noReason             = "-"
)

type Report struct {
	SchemaVersion int             `json:"schemaVersion"`
	Complete      bool            `json:"complete"`
	OutputDir     string          `json:"outputDir"`
	Clusters      []ClusterReport `json:"clusters"`
}

type ClusterReport struct {
	Cluster string     `json:"cluster"`
	Context string     `json:"context"`
	Scan    ScanReport `json:"scan"`
	Upload  UploadInfo `json:"upload"`
}

type ScanReport struct {
	Status      string             `json:"status"`
	ReasonCode  string             `json:"reasonCode"`
	Partial     bool               `json:"partial"`
	NotMeasured []NotMeasuredEntry `json:"notMeasured"`
	// PostureCounts is omitted when the scanner gave none (or the cluster has no CBOM).
	PostureCounts *PostureCounts `json:"postureCounts,omitempty"`
	// ClassicalRiskCounts and AssetCounts are omitted like PostureCounts.
	ClassicalRiskCounts *ClassicalRiskCounts `json:"classicalRiskCounts,omitempty"`
	AssetCounts         *AssetCounts         `json:"assetCounts,omitempty"`
}

type UploadInfo struct {
	Status     string `json:"status"`
	ReasonCode string `json:"reasonCode"`
	Repository string `json:"repository,omitempty"`
	Path       string `json:"path,omitempty"`
	Link       string `json:"link,omitempty"`
}

func writeReport(w io.Writer, report *Report) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	_, err = w.Write(append(data, '\n'))
	return err
}

// clusterTableRow is one row of the default (table) output. Tags follow the repo's coreutils.PrintTable convention.
// The scanner's own report uses the same order: status, reason, assets, posture counts, not measured.
type clusterTableRow struct {
	Cluster string `col-name:"Cluster"`
	Scan    string `col-name:"Scan"`
	Upload  string `col-name:"Upload"`
	Reason  string `col-name:"Reason"`
	Assets  string `col-name:"Assets"`
	// Posture and Risk are the worst-case verdicts of the posture and classical risk counts. "-" when the scanner gave none.
	Posture string `col-name:"Posture"`
	Risk    string `col-name:"Risk"`
	// The count columns are printed with --extended-table only.
	Vulnerable  string `col-name:"Vulnerable" extended:"true"`
	Hybrid      string `col-name:"Hybrid" extended:"true"`
	Safe        string `col-name:"Safe" extended:"true"`
	Unknown     string `col-name:"Unknown" extended:"true"`
	Weak        string `col-name:"Weak" extended:"true"`
	Deprecated  string `col-name:"Deprecated" extended:"true"`
	Acceptable  string `col-name:"Acceptable" extended:"true"`
	RiskUnknown string `col-name:"Risk unknown" extended:"true"`
	NotMeasured string `col-name:"Not measured"`
	// Asset types, extended only.
	Algorithms   string `col-name:"Algorithms" extended:"true"`
	Certificates string `col-name:"Certificates" extended:"true"`
	Protocols    string `col-name:"Protocols" extended:"true"`
}

// writeTableReport prints the default human readable output: one row per cluster (already sorted), the links, and the totals.
// With extended it also adds the classical risk and asset type columns and the not-measured detail.
// Every value that came from the scanner is sanitised again here; links and paths are printed in full (only the large text cap applies).
func writeTableReport(w io.Writer, report *Report, extended bool) error {
	text := func(s string) string { return utils.SanitizeText(s, utils.MaxPrintedTextRunes) }
	rows := make([]clusterTableRow, 0, len(report.Clusters))
	var links, notMeasured []string
	var scanned, partial, scanFailed, unreachable, uploaded, uploadFailed, empty int
	for _, cl := range report.Clusters {
		rows = append(rows, clusterRow(cl))
		if cl.Scan.Partial && len(cl.Scan.NotMeasured) > 0 {
			notMeasured = append(notMeasured, notMeasuredLines(cl)...)
		}
		if line := linkLine(cl, text); line != "" {
			links = append(links, line)
		}
		switch cl.Scan.Status {
		case StatusOK, StatusEmpty:
			scanned++
			if cl.Scan.Partial && cl.Scan.Status == StatusOK {
				partial++
			}
			if cl.Scan.Status == StatusEmpty {
				empty++
			}
		case StatusUnreachable:
			unreachable++
		default:
			scanFailed++
		}
		switch cl.Upload.Status {
		case UploadStatusUploaded:
			uploaded++
		case UploadStatusFailed:
			uploadFailed++
		}
	}
	var err error
	switch {
	case len(rows) == 0:
		_, err = fmt.Fprintln(w, "No cluster was scanned.")
	default:
		err = printTable(w, rows, extended)
	}
	if err != nil {
		return err
	}
	var b strings.Builder
	if extended && len(notMeasured) > 0 {
		b.WriteString("\nNot measured:\n" + strings.Join(notMeasured, "\n") + "\n")
	}
	if len(links) > 0 {
		b.WriteString("\nLinks:\n" + strings.Join(links, "\n\n") + "\n")
	}
	fmt.Fprintf(&b, "\nTotal: %d cluster(s): %d scanned (%d partial), %d scan failed, %d unreachable; %d uploaded, %d upload failed.\n",
		len(report.Clusters), scanned, partial, scanFailed, unreachable, uploaded, uploadFailed)
	if empty > 0 {
		b.WriteString(emptyHint + "\n")
	}
	if !report.Complete {
		b.WriteString("The scan did not finish: the list above may be incomplete.\n")
	}
	_, err = io.WriteString(w, b.String())
	return err
}

// emptyHint explains the "empty" scan status; printed once when any cluster has it.
const emptyHint = `empty: reached but no crypto assets were found; check "Not measured" (--extended-table) before reading it as nothing there`

func clusterRow(cl ClusterReport) clusterTableRow {
	row := clusterTableRow{Cluster: utils.Sanitize(cl.Cluster), Scan: scanCell(cl.Scan), Upload: utils.Sanitize(cl.Upload.Status), Reason: reasonCell(cl),
		Assets: noReason, Posture: postureCell(cl.Scan.PostureCounts), Risk: riskCell(cl.Scan.ClassicalRiskCounts), Vulnerable: noReason, Hybrid: noReason, Safe: noReason, Unknown: noReason,
		NotMeasured: noReason, Weak: noReason, Deprecated: noReason, Acceptable: noReason, RiskUnknown: noReason,
		Algorithms: noReason, Certificates: noReason, Protocols: noReason}
	if pc := cl.Scan.PostureCounts; pc != nil {
		row.Vulnerable, row.Hybrid, row.Safe, row.Unknown = strconv.Itoa(pc.QuantumVulnerable), strconv.Itoa(pc.Hybrid), strconv.Itoa(pc.QuantumSafe), strconv.Itoa(pc.Unknown)
	}
	if rc := cl.Scan.ClassicalRiskCounts; rc != nil {
		row.Weak, row.Deprecated, row.Acceptable, row.RiskUnknown = strconv.Itoa(rc.Weak), strconv.Itoa(rc.Deprecated), strconv.Itoa(rc.Acceptable), strconv.Itoa(rc.Unknown)
	}
	if ac := cl.Scan.AssetCounts; ac != nil {
		row.Assets = strconv.Itoa(ac.Total)
		row.Algorithms, row.Certificates, row.Protocols = strconv.Itoa(ac.Algorithm), strconv.Itoa(ac.Certificate), strconv.Itoa(ac.Protocol)
	}
	// Only a cluster that reached the scanner's collectors has a not-measured count; an unreachable or failed one shows "-".
	if hasCbom(cl.Scan.Status) {
		row.NotMeasured = strconv.Itoa(len(cl.Scan.NotMeasured))
	}
	return row
}

// riskCell is the worst-case verdict of the classical risk counts: weak if any, else deprecated, else unknown, else
// acceptable; "none" when all are zero and "-" when the scanner gave no counts.
func riskCell(rc *ClassicalRiskCounts) string {
	switch {
	case rc == nil:
		return noReason
	case rc.Weak > 0:
		return "weak"
	case rc.Deprecated > 0:
		return "deprecated"
	case rc.Unknown > 0:
		return "unknown"
	case rc.Acceptable > 0:
		return "acceptable"
	}
	return "none"
}

// postureCell is the worst-case verdict of the counts: quantum-vulnerable if any, else unknown, else hybrid, else
// quantum-safe; "none" when all are zero and "-" when the scanner gave no counts.
func postureCell(pc *PostureCounts) string {
	switch {
	case pc == nil:
		return noReason
	case pc.QuantumVulnerable > 0:
		return "quantum-vulnerable"
	case pc.Unknown > 0:
		return "unknown"
	case pc.Hybrid > 0:
		return "hybrid"
	case pc.QuantumSafe > 0:
		return "quantum-safe"
	}
	return "none"
}

// printTable renders like coreutils.PrintTable (light style, separated rows) but into w, so one stream carries the whole output.
// coreutils gives every column the same share of the terminal width, which wraps even short values ("unreachab/le") once there
// are many columns; the widths here follow the content instead, and only the widest columns are shortened when the table does not fit.
func printTable(w io.Writer, rows []clusterTableRow, extended bool) error {
	tableWriter, err := coreutils.PrepareTable(rows, "", extended)
	if err != nil {
		return err
	}
	widths := columnWidths(rows, extended, availableTableWidth())
	configs := make([]table.ColumnConfig, len(widths))
	for i, width := range widths {
		configs[i] = table.ColumnConfig{Number: i + 1, WidthMax: width}
	}
	tableWriter.SetColumnConfigs(configs)
	tableWriter.SetStyle(table.StyleLight)
	tableWriter.Style().Options.SeparateRows = true
	tableWriter.SetOutputMirror(w)
	tableWriter.Render()
	return nil
}

// minShrunkColumnWidth is the narrowest a column is made to fit the terminal; a column that is already narrower is left alone.
const minShrunkColumnWidth = 10

// availableTableWidth is the terminal width. When stdout is not a terminal (a pipe or a file) the table is not shortened at all.
func availableTableWidth() int {
	if log.IsStdOutTerminal() {
		if width, _, err := term.GetSize(int(os.Stdout.Fd())); err == nil && width > 0 { // #nosec G115 -- stdout fd
			return width
		}
	}
	return math.MaxInt32
}

// columnWidths returns the maximum width of every printed column: its natural width (the longest header or cell),
// shortened, widest column first, until the whole table (cells, padding and borders) fits in total.
func columnWidths(rows []clusterTableRow, extended bool, total int) []int {
	rowType := reflect.TypeOf(clusterTableRow{})
	var fields []int
	var widths []int
	for i := 0; i < rowType.NumField(); i++ {
		field := rowType.Field(i)
		name, ok := field.Tag.Lookup("col-name")
		if !ok || (!extended && field.Tag.Get("extended") == "true") {
			continue
		}
		fields = append(fields, i)
		width := utf8.RuneCountInString(name)
		for _, row := range rows {
			for _, line := range strings.Split(reflect.ValueOf(row).Field(i).String(), "\n") {
				width = max(width, utf8.RuneCountInString(line))
			}
		}
		widths = append(widths, width)
	}
	// Every column has one space of padding on each side and one border; one more border closes the table.
	available := total - (3*len(widths) + 1)
	sum := func() (n int) {
		for _, width := range widths {
			n += width
		}
		return
	}
	for sum() > available {
		widest := 0
		for i, width := range widths {
			if width > widths[widest] {
				widest = i
			}
		}
		if widths[widest] <= minShrunkColumnWidth {
			break
		}
		widths[widest]--
	}
	return widths
}

// scanCell is the bare scan status; never the reason or the not-measured detail (printed in the REASON column and under the table).
func scanCell(s ScanReport) string {
	cell := utils.Sanitize(s.Status)
	if s.Partial && s.Status == StatusOK {
		cell += " (partial)"
	}
	return cell
}

// reasonCell is the single most relevant reason: the scan reason when the scan is not ok, else the upload reason when the upload
// failed or was skipped for a real reason (not just because the scan was not ok), else "-".
func reasonCell(cl ClusterReport) string {
	if !hasCbom(cl.Scan.Status) && hasReason(cl.Scan.ReasonCode) {
		return utils.Sanitize(cl.Scan.ReasonCode)
	}
	u := cl.Upload
	if (u.Status == UploadStatusFailed || u.Status == UploadStatusSkipped) && hasReason(u.ReasonCode) && u.ReasonCode != ReasonScanNotOk {
		return utils.Sanitize(u.ReasonCode)
	}
	return noReason
}

func hasReason(code string) bool { return code != "" && code != noReason }

// linkLine is "  <cluster>: <link>" (or repository/path when no link could be built); empty when the cluster has neither.
// Printed outside the table, in full and without escape sequences, so the URL can be copied.
func linkLine(cl ClusterReport, text func(string) string) string {
	u := cl.Upload
	switch {
	case u.Link != "":
		return "  " + utils.Sanitize(cl.Cluster) + ": " + text(u.Link)
	case u.Path != "":
		return "  " + utils.Sanitize(cl.Cluster) + ": " + text(strings.TrimSuffix(u.Repository, "/")+"/"+strings.TrimPrefix(u.Path, "/"))
	}
	return ""
}

const (
	probeAreaPrefix = "probe:"
	noReasonLabel   = "unspecified"
)

// notMeasuredLines renders the not-measured detail of one partial cluster: a heading, then one line per reason (in order
// of first appearance) with the comma separated areas; probe areas ("probe:...") are collapsed into a count per reason.
func notMeasuredLines(cl ClusterReport) []string {
	type group struct {
		reason string
		areas  []string
		probes int
	}
	var groups []*group
	index := map[string]*group{}
	for _, entry := range cl.Scan.NotMeasured {
		reason := utils.Sanitize(entry.Reason)
		if reason == "" {
			reason = noReasonLabel
		}
		g := index[reason]
		if g == nil {
			g = &group{reason: reason}
			index[reason] = g
			groups = append(groups, g)
		}
		if strings.HasPrefix(entry.Area, probeAreaPrefix) {
			g.probes++
		} else {
			g.areas = append(g.areas, utils.Sanitize(entry.Area))
		}
	}
	noun := "areas"
	if len(cl.Scan.NotMeasured) == 1 {
		noun = "area"
	}
	lines := []string{fmt.Sprintf("  %s: %d %s not measured", utils.Sanitize(cl.Cluster), len(cl.Scan.NotMeasured), noun)}
	for _, g := range groups {
		items := g.areas
		if g.probes == 1 {
			items = append(items, "1 TLS probe")
		} else if g.probes > 1 {
			items = append(items, fmt.Sprintf("%d TLS probes", g.probes))
		}
		lines = append(lines, "    "+g.reason+": "+strings.Join(items, ", "))
	}
	return lines
}
