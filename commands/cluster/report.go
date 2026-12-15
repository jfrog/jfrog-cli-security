package cluster

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jfrog/jfrog-cli-core/v2/utils/coreutils"
	"github.com/jfrog/jfrog-cli-security/utils"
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
type clusterTableRow struct {
	Cluster string `col-name:"Cluster"`
	Scan    string `col-name:"Scan"`
	Upload  string `col-name:"Upload"`
	Reason  string `col-name:"Reason"`
	// Posture is the worst-case verdict of the counts; the four count columns follow. "-" when the scanner gave none.
	Posture    string `col-name:"Posture"`
	Vulnerable string `col-name:"Vulnerable"`
	Hybrid     string `col-name:"Hybrid"`
	Safe       string `col-name:"Safe"`
	Unknown    string `col-name:"Unknown"`
}

// writeTableReport prints the default human readable output: one row per cluster, then a footer with the totals, the overall
// result, the output directory and the hostnames note. failures are the reasons the exit code is non-zero (empty on success).
// Every value that came from the scanner is sanitised again here; links and paths are printed in full (only the large text cap applies).
func writeTableReport(w io.Writer, report *Report, failures []string) error {
	text := func(s string) string { return utils.SanitizeText(s, utils.MaxPrintedTextRunes) }
	rows := make([]clusterTableRow, 0, len(report.Clusters))
	var links, notMeasured []string
	var scanned, partial, scanFailed, unreachable, uploaded, uploadFailed, empty int
	var totals PostureCounts
	var hasTotals bool
	for _, cl := range report.Clusters {
		rows = append(rows, clusterRow(cl))
		if pc := cl.Scan.PostureCounts; pc != nil {
			hasTotals = true
			totals.QuantumSafe += pc.QuantumSafe
			totals.Hybrid += pc.Hybrid
			totals.QuantumVulnerable += pc.QuantumVulnerable
			totals.Unknown += pc.Unknown
		}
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
	if len(rows) == 0 {
		if _, err := fmt.Fprintln(w, "No cluster was scanned."); err != nil {
			return err
		}
	} else if err := printClusterTable(w, rows); err != nil {
		return err
	}
	var b strings.Builder
	if len(notMeasured) > 0 {
		b.WriteString("\nNot measured:\n" + strings.Join(notMeasured, "\n") + "\n")
	}
	if len(links) > 0 {
		b.WriteString("\nLinks:\n" + strings.Join(links, "\n\n") + "\n")
	}
	fmt.Fprintf(&b, "\nTotal: %d cluster(s): %d scanned (%d partial), %d scan failed, %d unreachable; %d uploaded, %d upload failed.\n",
		len(report.Clusters), scanned, partial, scanFailed, unreachable, uploaded, uploadFailed)
	if hasTotals {
		fmt.Fprintf(&b, "Posture totals: %d quantum-vulnerable, %d hybrid, %d quantum-safe, %d unknown\n", totals.QuantumVulnerable, totals.Hybrid, totals.QuantumSafe, totals.Unknown)
	}
	if empty > 0 {
		b.WriteString(emptyHint + "\n")
	}
	if !report.Complete {
		b.WriteString("The scan did not finish: the list above may be incomplete.\n")
	}
	if len(failures) == 0 {
		b.WriteString("Result: success\n")
	} else {
		fmt.Fprintf(&b, "Result: FAILED (non-zero exit code): %s\n", text(strings.Join(failures, "; ")))
	}
	fmt.Fprintf(&b, "Output directory: %s\n", text(report.OutputDir))
	b.WriteString("Per-cluster scanner logs (*.log) are in the output directory.\n")
	b.WriteString("The files in the output directory contain cluster hostnames and addresses; handle them accordingly.\n")
	_, err := io.WriteString(w, b.String())
	return err
}

// emptyHint explains the "empty" scan status; printed once when any cluster has it.
const emptyHint = `empty: reached but no crypto assets were found; check "Not measured" before reading it as nothing there`

func clusterRow(cl ClusterReport) clusterTableRow {
	row := clusterTableRow{Cluster: utils.Sanitize(cl.Cluster), Scan: scanCell(cl.Scan), Upload: utils.Sanitize(cl.Upload.Status), Reason: reasonCell(cl),
		Posture: postureCell(cl.Scan.PostureCounts), Vulnerable: noReason, Hybrid: noReason, Safe: noReason, Unknown: noReason}
	if pc := cl.Scan.PostureCounts; pc != nil {
		row.Vulnerable, row.Hybrid, row.Safe, row.Unknown = strconv.Itoa(pc.QuantumVulnerable), strconv.Itoa(pc.Hybrid), strconv.Itoa(pc.QuantumSafe), strconv.Itoa(pc.Unknown)
	}
	return row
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

// printClusterTable renders like coreutils.PrintTable (light style, separated rows) but into w, so one stream carries the whole output.
func printClusterTable(w io.Writer, rows []clusterTableRow) error {
	tableWriter, err := coreutils.PrepareTable(rows, "", false)
	if err != nil {
		return err
	}
	tableWriter.SetStyle(table.StyleLight)
	tableWriter.Style().Options.SeparateRows = true
	tableWriter.SetOutputMirror(w)
	tableWriter.Render()
	return nil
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
