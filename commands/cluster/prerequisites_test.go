package cluster

import (
	"os"
	"path/filepath"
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

func TestCheckLocalAnalyzerManager(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "analyzerManager")
	require.NoError(t, os.WriteFile(binary, []byte("#!/bin/sh\n"), 0o600))
	assert.NoError(t, checkLocalAnalyzerManager(binary))
	err := checkLocalAnalyzerManager(filepath.Join(dir, "missing"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not usable")
	err = checkLocalAnalyzerManager(dir)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "directory")
}

func TestCheckAnalyzerManagerVersion(t *testing.T) {
	assert.NoError(t, CheckAnalyzerManagerVersion(MinAnalyzerManagerVersion))
	assert.NoError(t, CheckAnalyzerManagerVersion("99.0.0"))
	err := CheckAnalyzerManagerVersion("1.60.0")
	require.Error(t, err)
	assert.Contains(t, err.Error(), MinAnalyzerManagerVersion)
}
