package cluster

import (
	"strconv"
	"testing"

	"github.com/jfrog/gofrog/version"
	"github.com/jfrog/jfrog-cli-security/jas"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckAnalyzerManagerVersion(t *testing.T) {
	// An empty pin means "not pinned": the default version is selected.
	t.Setenv(jas.AnalyzerManagerVersionEnvVariable, "")
	defaultVersion := jas.GetAnalyzerManagerVersion()
	testCases := []struct {
		version string
		wantErr bool
	}{
		{version: "1.60.0", wantErr: true},
		{version: defaultVersion, wantErr: !version.NewVersion(defaultVersion).AtLeast(MinAnalyzerManagerVersion)},
		{version: MinAnalyzerManagerVersion},
		{version: "99.0.0"},
	}
	for _, tc := range testCases {
		t.Run(tc.version, func(t *testing.T) {
			err := CheckAnalyzerManagerVersion(tc.version)
			if !tc.wantErr {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), MinAnalyzerManagerVersion)
		})
	}
}

func TestAnalyzerManagerVersionUsesPin(t *testing.T) {
	t.Setenv(jas.AnalyzerManagerVersionEnvVariable, "99.1.0")
	assert.NoError(t, CheckAnalyzerManagerVersion(jas.GetAnalyzerManagerVersion()))
}

func TestAnalyzerManagerExitCodeError(t *testing.T) {
	for code, want := range map[int]string{
		31: "not entitled", 13: "does not support", 55: "operating system", 51: "failed", 52: "platform", 54: "handshake",
	} {
		t.Run("exit "+strconv.Itoa(code), func(t *testing.T) {
			err := analyzerManagerExitCodeError(code)
			require.Error(t, err, "31 is never success")
			assert.Contains(t, err.Error(), want)
		})
	}
	// The scanner's own codes and unknown codes are not the Analyzer Manager's: the caller decides.
	for _, code := range []int{0, 7, 110, 114} {
		assert.NoError(t, analyzerManagerExitCodeError(code), "exit %d", code)
	}
}
