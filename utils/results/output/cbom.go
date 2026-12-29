package output

import (
	"fmt"
	"strings"

	"github.com/jfrog/jfrog-cli-core/v2/utils/coreutils"
	"github.com/jfrog/jfrog-cli-security/utils"
	"github.com/jfrog/jfrog-cli-security/utils/formats"
	"github.com/jfrog/jfrog-cli-security/utils/results"
	"github.com/jfrog/jfrog-client-go/utils/log"
)

const (
	// notMeasuredFootnote explains the "Not measured areas*" column; printed right under the table.
	notMeasuredFootnote = "* Not measured areas: parts of the target that could not be read or probed; --extended-table lists them."
	probeAreaPrefix     = "probe:"
	noReasonLabel       = "unspecified"
	// emptyCbomHint explains the "empty" status; printed once when any target has it.
	emptyCbomHint = `empty: reached but no crypto assets were found; check "Not measured" (--extended-table) before reading it as nothing there`
)

// PrintCbomTable prints the CBOM table. Set printExtended to true to print fields with 'extended' tag.
func PrintCbomTable(tables formats.ResultsTables, printExtended bool) error {
	// Space before the tables
	log.Output()
	return coreutils.PrintTable(tables.CbomTable, "Cryptographic Posture", "No target was scanned", printExtended)
}

func (rw *ResultsWriter) printCbomIfNeeded(tableContent formats.ResultsTables) error {
	if !rw.commandResults.IncludesCbom() {
		return nil
	}
	if err := PrintCbomTable(tableContent, rw.printExtended); err != nil {
		return err
	}
	if len(tableContent.CbomTable) > 0 {
		log.Output(notMeasuredFootnote)
	}
	var notMeasured, links []string
	hasEmpty := false
	for _, target := range rw.commandResults.Targets {
		if target.CbomResults == nil || target.CbomResults.Posture == nil {
			continue
		}
		cbom := target.CbomResults.Posture
		name := utils.Sanitize(target.Name)
		if rw.printExtended && cbom.HasCbom() && len(cbom.NotMeasured) > 0 {
			notMeasured = append(notMeasured, notMeasuredLines(name, cbom)...)
		}
		if line := cbomLinkLine(name, cbom.Upload); line != "" {
			links = append(links, line)
		}
		hasEmpty = hasEmpty || cbom.Status == results.CbomStatusEmpty
	}
	if len(notMeasured) > 0 {
		log.Output("\nNot measured:\n" + strings.Join(notMeasured, "\n"))
	}
	if len(links) > 0 {
		log.Output("\nLinks:\n" + strings.Join(links, "\n\n"))
	}
	if hasEmpty {
		log.Output("\n" + emptyCbomHint)
	}
	return nil
}

// cbomLinkLine is "  <target>: <link>" (or repository/path when no link could be built); empty when the target has neither.
// Printed outside the table, in full and without escape sequences, so the URL can be copied.
func cbomLinkLine(name string, upload *results.CbomUpload) string {
	text := func(s string) string { return utils.SanitizeText(s, utils.MaxPrintedTextRunes) }
	switch {
	case upload == nil:
	case upload.Link != "":
		return "  " + name + ": " + text(upload.Link)
	case upload.Path != "":
		return "  " + name + ": " + text(strings.TrimSuffix(upload.Repository, "/")+"/"+strings.TrimPrefix(upload.Path, "/"))
	}
	return ""
}

// notMeasuredLines renders the not-measured detail of one target: a heading, then one line per reason (in order
// of first appearance) with the comma separated areas; probe areas ("probe:...") are collapsed into a count per reason.
func notMeasuredLines(name string, cbom *results.CryptoPosture) []string {
	type group struct {
		reason string
		areas  []string
		probes int
	}
	var groups []*group
	index := map[string]*group{}
	for _, entry := range cbom.NotMeasured {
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
	if len(cbom.NotMeasured) == 1 {
		noun = "area"
	}
	lines := []string{fmt.Sprintf("  %s: %d %s not measured", name, len(cbom.NotMeasured), noun)}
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
