package formats

import (
	"strconv"

	"github.com/jfrog/jfrog-cli-security/cbom"
)

// noValue is printed in a table cell that has no value (the scan gave no counts for the target).
const noValue = "-"

// CryptoPostureRow is the crypto posture of one scan target (its CBOM scan status, counts, not-measured areas and upload) in the simple-json output.
type CryptoPostureRow struct {
	// Name is the display name of the target (cluster name, image name...).
	Name string `json:"name"`
	// Target is the physical location (kube context, image reference...).
	Target     string `json:"target,omitempty"`
	Status     string `json:"status"`
	ReasonCode string `json:"reasonCode,omitempty"`
	// Partial is true when the scan finished but some areas could not be measured (a not-found area is not a gap).
	Partial             bool                      `json:"partial"`
	NotMeasured         []cbom.NotMeasuredEntry   `json:"notMeasured"`
	PostureCounts       *cbom.PostureCounts       `json:"postureCounts,omitempty"`
	ClassicalRiskCounts *cbom.ClassicalRiskCounts `json:"classicalRiskCounts,omitempty"`
	AssetCounts         *cbom.AssetCounts         `json:"assetCounts,omitempty"`
	Upload              *CbomUploadRow            `json:"upload,omitempty"`
}

type CbomUploadRow struct {
	Status     string `json:"status"`
	ReasonCode string `json:"reasonCode,omitempty"`
	Repository string `json:"repository,omitempty"`
	Path       string `json:"path,omitempty"`
	Link       string `json:"link,omitempty"`
}

// CryptoPostureTableRow is one row of the crypto posture table. The count columns are printed with the extended table only.
type CryptoPostureTableRow struct {
	Name string `col-name:"Target"`
	Scan string `col-name:"Scan"`
	// Upload and Reason are hidden when no row has a value.
	Upload string `col-name:"Upload" omitempty:"true"`
	Reason string `col-name:"Reason" omitempty:"true"`
	Assets string `col-name:"Assets"`
	// Asset types.
	Algorithms   string `col-name:"Algorithms" extended:"true"`
	Certificates string `col-name:"Certificates" extended:"true"`
	Protocols    string `col-name:"Protocols" extended:"true"`
	// Posture and Risk are the worst-case verdicts of the posture and classical risk counts.
	// Each verdict is followed by its own counts (extended only).
	Posture     string `col-name:"Quantum posture"`
	Vulnerable  string `col-name:"Vulnerable" extended:"true"`
	Hybrid      string `col-name:"Hybrid" extended:"true"`
	Safe        string `col-name:"Safe" extended:"true"`
	Unknown     string `col-name:"Unknown" extended:"true"`
	Risk        string `col-name:"Classical risk"`
	Weak        string `col-name:"Weak" extended:"true"`
	Deprecated  string `col-name:"Deprecated" extended:"true"`
	Acceptable  string `col-name:"Acceptable" extended:"true"`
	RiskUnknown string `col-name:"Risk unknown" extended:"true"`
	NotMeasured string `col-name:"Not measured areas*"`
}

// ConvertToCryptoPostureTableRow converts the simple-json crypto posture rows to table rows.
func ConvertToCryptoPostureTableRow(rows []CryptoPostureRow) (tableRows []CryptoPostureTableRow) {
	for _, r := range rows {
		row := CryptoPostureTableRow{
			Name: r.Name, Scan: r.Status, Reason: r.ReasonCode,
			Assets: noValue, Posture: cbom.PostureVerdict(r.PostureCounts), Risk: cbom.RiskVerdict(r.ClassicalRiskCounts),
			Vulnerable: noValue, Hybrid: noValue, Safe: noValue, Unknown: noValue,
			Weak: noValue, Deprecated: noValue, Acceptable: noValue, RiskUnknown: noValue,
			NotMeasured: noValue, Algorithms: noValue, Certificates: noValue, Protocols: noValue,
		}
		if r.Partial && r.Status == "ok" {
			row.Scan = "partial"
		}
		if r.Upload != nil {
			row.Upload = r.Upload.Status
			if row.Reason == "" && r.Upload.Status == "failed" {
				row.Reason = r.Upload.ReasonCode
			}
		}
		if pc := r.PostureCounts; pc != nil {
			row.Vulnerable, row.Hybrid, row.Safe, row.Unknown = strconv.Itoa(pc.QuantumVulnerable), strconv.Itoa(pc.Hybrid), strconv.Itoa(pc.QuantumSafe), strconv.Itoa(pc.Unknown)
		}
		if rc := r.ClassicalRiskCounts; rc != nil {
			row.Weak, row.Deprecated, row.Acceptable, row.RiskUnknown = strconv.Itoa(rc.Weak), strconv.Itoa(rc.Deprecated), strconv.Itoa(rc.Acceptable), strconv.Itoa(rc.Unknown)
		}
		if ac := r.AssetCounts; ac != nil {
			row.Assets = strconv.Itoa(ac.Total)
			row.Algorithms, row.Certificates, row.Protocols = strconv.Itoa(ac.Algorithm), strconv.Itoa(ac.Certificate), strconv.Itoa(ac.Protocol)
		}
		if r.Status == "ok" || r.Status == "empty" {
			row.NotMeasured = renderCount(styleWarn, len(r.NotMeasured))
		}
		// The reason is red when something failed, yellow otherwise.
		reasonStyle := styleWarn
		if row.Scan == "failed" || row.Scan == "unreachable" || row.Upload == "failed" {
			reasonStyle = styleBad
		}
		row.Reason = render(reasonStyle, row.Reason)
		row.Scan, row.Upload = renderFrom(scanStyles, row.Scan), renderFrom(uploadStyles, row.Upload)
		row.Posture, row.Risk = renderVerdict(postureStyles, row.Posture), renderVerdict(riskStyles, row.Risk)
		tableRows = append(tableRows, row)
	}
	return
}
