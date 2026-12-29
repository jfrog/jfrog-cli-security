package cbomutils

// Verdict values. A verdict is the worst case found in a set of counts.
const (
	// VerdictNone is returned when every count is zero: nothing was classified.
	VerdictNone = "none"
	// VerdictUnavailable is returned when no counts exist at all (the producer gave none, or the target has no CBOM).
	VerdictUnavailable = "-"

	PostureQuantumVulnerable = "quantum-vulnerable"
	PostureUnknown           = "unknown"
	PostureHybrid            = "hybrid"
	PostureQuantumSafe       = "quantum-safe"

	RiskWeak       = "weak"
	RiskDeprecated = "deprecated"
	RiskUnknown    = "unknown"
	RiskAcceptable = "acceptable"
)

// PostureVerdict is the worst-case quantum posture of the counts: quantum-vulnerable if any, else unknown, else hybrid,
// else quantum-safe. "unknown" ranks above hybrid and quantum-safe so an unclassified asset is never read as safe.
// It returns VerdictNone when all counts are zero and VerdictUnavailable when pc is nil.
func PostureVerdict(pc *PostureCounts) string {
	switch {
	case pc == nil:
		return VerdictUnavailable
	case pc.QuantumVulnerable > 0:
		return PostureQuantumVulnerable
	case pc.Unknown > 0:
		return PostureUnknown
	case pc.Hybrid > 0:
		return PostureHybrid
	case pc.QuantumSafe > 0:
		return PostureQuantumSafe
	}
	return VerdictNone
}

// RiskVerdict is the worst-case classical risk of the counts: weak if any, else deprecated, else unknown, else acceptable.
// "unknown" ranks above acceptable for the same reason as in PostureVerdict.
// It returns VerdictNone when all counts are zero and VerdictUnavailable when rc is nil.
func RiskVerdict(rc *ClassicalRiskCounts) string {
	switch {
	case rc == nil:
		return VerdictUnavailable
	case rc.Weak > 0:
		return RiskWeak
	case rc.Deprecated > 0:
		return RiskDeprecated
	case rc.Unknown > 0:
		return RiskUnknown
	case rc.Acceptable > 0:
		return RiskAcceptable
	}
	return VerdictNone
}

// PostureWorstCount is the number of assets in the bucket of the PostureVerdict (0 when there is no verdict bucket).
func PostureWorstCount(pc *PostureCounts) int {
	switch {
	case pc == nil:
		return 0
	case pc.QuantumVulnerable > 0:
		return pc.QuantumVulnerable
	case pc.Unknown > 0:
		return pc.Unknown
	case pc.Hybrid > 0:
		return pc.Hybrid
	}
	return pc.QuantumSafe
}

// RiskWorstCount is the number of assets in the bucket of the RiskVerdict (0 when there is no verdict bucket).
func RiskWorstCount(rc *ClassicalRiskCounts) int {
	switch {
	case rc == nil:
		return 0
	case rc.Weak > 0:
		return rc.Weak
	case rc.Deprecated > 0:
		return rc.Deprecated
	case rc.Unknown > 0:
		return rc.Unknown
	}
	return rc.Acceptable
}
