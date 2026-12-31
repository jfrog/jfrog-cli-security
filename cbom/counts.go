// Package cbom holds the CBOM (cryptographic bill of materials) vocabulary shared by the commands that report one:
// the counts a scanner gives per quantum posture, per classical risk and per asset type, the areas it could not measure,
// and the worst-case verdict of the posture and risk counts. It has no I/O and knows nothing about any command, so
// the cluster scan (cbom/cluster) and any later command that reports a CBOM show the same facts the same way.
package cbom

// PostureCounts is the number of CBOM components per quantum posture, as in the scanner's clusters[].postureCounts.
type PostureCounts struct {
	QuantumSafe       int `json:"quantum-safe"`
	Hybrid            int `json:"hybrid"`
	QuantumVulnerable int `json:"quantum-vulnerable"`
	Unknown           int `json:"unknown"`
}

// ClassicalRiskCounts is the number of CBOM components per classical risk, as in the scanner's clusters[].classicalRiskCounts.
type ClassicalRiskCounts struct {
	Weak       int `json:"weak"`
	Deprecated int `json:"deprecated"`
	Acceptable int `json:"acceptable"`
	Unknown    int `json:"unknown"`
}

// AssetCounts is the number of crypto assets in a CBOM, in total and by type, as in the scanner's clusters[].assetCounts.
type AssetCounts struct {
	Total       int `json:"total"`
	Algorithm   int `json:"algorithm"`
	Certificate int `json:"certificate"`
	Protocol    int `json:"protocol"`
}

// NotMeasuredEntry is one area the scanner could not measure and why. Both strings are the scanner's closed codes. Reason is empty when the scanner gave none.
type NotMeasuredEntry struct {
	Area   string `json:"area"`
	Reason string `json:"reason"`
}

// ReasonNotFound is the scanner reason for an optional API or component that the cluster does not have (for example a CRD that is not installed).
const ReasonNotFound = "not-found"

// HasMeasurementGap reports whether the cluster could not be measured in some area: any not-measured entry whose reason is not
// ReasonNotFound. A not-found area is listed, but it is not a gap: nearly every cluster lacks some optional component, so counting it
// would make every scan partial.
func HasMeasurementGap(entries []NotMeasuredEntry) bool {
	for _, e := range entries {
		if e.Reason != ReasonNotFound {
			return true
		}
	}
	return false
}
