package cbomutils

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestHasMeasurementGap(t *testing.T) {
	notFound := NotMeasuredEntry{Area: "istio", Reason: "not-found"}
	assert.False(t, HasMeasurementGap(nil))
	assert.False(t, HasMeasurementGap([]NotMeasuredEntry{notFound, {Area: "crds", Reason: "not-found"}}))
	assert.True(t, HasMeasurementGap([]NotMeasuredEntry{notFound, {Area: "secrets", Reason: "permission-denied"}}))
	assert.True(t, HasMeasurementGap([]NotMeasuredEntry{{Area: "nodes"}}), "no reason given is a gap")
}
