package cluster

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckClusterScanPrerequisites(t *testing.T) {
	yes := func() (bool, error) { return true, nil }
	no := func() (bool, error) { return false, nil }
	assert.NoError(t, checkClusterScanPrerequisites("3.155.0", yes))
	assert.NoError(t, checkClusterScanPrerequisites("3.200.1", yes))
	err := checkClusterScanPrerequisites("3.154.9", yes)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "3.155.0")
	err = checkClusterScanPrerequisites("3.155.0", no)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not entitled")
}

func TestCheckResultsRepository(t *testing.T) {
	assert.NoError(t, checkResultsRepository(func() (bool, error) { return true, nil }))
	err := checkResultsRepository(func() (bool, error) { return false, nil })
	require.Error(t, err)
	assert.Contains(t, err.Error(), ResultsRepoName)
	assert.Contains(t, err.Error(), "local generic repository")
	assert.Contains(t, err.Error(), "indexed by Xray")
	err = checkResultsRepository(func() (bool, error) { return false, errors.New("boom") })
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to check")
	assert.Contains(t, err.Error(), "boom")
}
