package cbomutils

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPostureVerdict(t *testing.T) {
	tests := []struct {
		name   string
		counts *PostureCounts
		want   string
	}{
		{"absent", nil, VerdictUnavailable},
		{"all zero", &PostureCounts{}, VerdictNone},
		{"vulnerable wins", &PostureCounts{QuantumSafe: 5, Hybrid: 2, QuantumVulnerable: 1, Unknown: 9}, PostureQuantumVulnerable},
		{"unknown beats hybrid and safe", &PostureCounts{QuantumSafe: 5, Hybrid: 2, Unknown: 1}, PostureUnknown},
		{"hybrid beats safe", &PostureCounts{QuantumSafe: 5, Hybrid: 1}, PostureHybrid},
		{"safe", &PostureCounts{QuantumSafe: 1}, PostureQuantumSafe},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { assert.Equal(t, tt.want, PostureVerdict(tt.counts)) })
	}
}

func TestRiskVerdict(t *testing.T) {
	tests := []struct {
		name   string
		counts *ClassicalRiskCounts
		want   string
	}{
		{"absent", nil, VerdictUnavailable},
		{"all zero", &ClassicalRiskCounts{}, VerdictNone},
		{"acceptable", &ClassicalRiskCounts{Acceptable: 5}, RiskAcceptable},
		{"unknown beats acceptable", &ClassicalRiskCounts{Acceptable: 5, Unknown: 1}, RiskUnknown},
		{"deprecated beats unknown", &ClassicalRiskCounts{Unknown: 1, Deprecated: 1}, RiskDeprecated},
		{"weak wins", &ClassicalRiskCounts{Deprecated: 1, Weak: 1, Acceptable: 9}, RiskWeak},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { assert.Equal(t, tt.want, RiskVerdict(tt.counts)) })
	}
}

// The JSON field names are part of the `jf cluster scan --format json` contract and of the scanner's summary.json:
// moving the types must not change them.
func TestCountsJSONShape(t *testing.T) {
	cases := []struct {
		value any
		want  string
	}{
		{PostureCounts{QuantumSafe: 1, Hybrid: 2, QuantumVulnerable: 3, Unknown: 4}, `{"quantum-safe":1,"hybrid":2,"quantum-vulnerable":3,"unknown":4}`},
		{ClassicalRiskCounts{Weak: 1, Deprecated: 2, Acceptable: 3, Unknown: 4}, `{"weak":1,"deprecated":2,"acceptable":3,"unknown":4}`},
		{AssetCounts{Total: 4, Algorithm: 1, Certificate: 2, Protocol: 1}, `{"total":4,"algorithm":1,"certificate":2,"protocol":1}`},
		{NotMeasuredEntry{Area: "network", Reason: "no-probe"}, `{"area":"network","reason":"no-probe"}`},
	}
	for _, c := range cases {
		got, err := json.Marshal(c.value)
		require.NoError(t, err)
		assert.JSONEq(t, c.want, string(got))
	}
}

func TestWorstCountsAreTheVerdictBucket(t *testing.T) {
	assert.Equal(t, 3, PostureWorstCount(&PostureCounts{QuantumVulnerable: 3, Unknown: 5, QuantumSafe: 9}))
	assert.Equal(t, 5, PostureWorstCount(&PostureCounts{Unknown: 5, Hybrid: 2}))
	assert.Equal(t, 2, PostureWorstCount(&PostureCounts{Hybrid: 2, QuantumSafe: 9}))
	assert.Equal(t, 9, PostureWorstCount(&PostureCounts{QuantumSafe: 9}))
	assert.Equal(t, 0, PostureWorstCount(nil))
	assert.Equal(t, 2, RiskWorstCount(&ClassicalRiskCounts{Weak: 2, Deprecated: 4}))
	assert.Equal(t, 4, RiskWorstCount(&ClassicalRiskCounts{Deprecated: 4, Acceptable: 1}))
	assert.Equal(t, 1, RiskWorstCount(&ClassicalRiskCounts{Unknown: 1, Acceptable: 7}))
	assert.Equal(t, 7, RiskWorstCount(&ClassicalRiskCounts{Acceptable: 7}))
	assert.Equal(t, 0, RiskWorstCount(nil))
}
