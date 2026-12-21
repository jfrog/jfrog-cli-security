package plugin

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-cli-core/v2/utils/coreutils"
)

func TestDownloadXrayLibPluginIfNeededSkipChecksumVerification(t *testing.T) {
	testCases := []struct {
		name           string
		skipEnvValue   string
		cached         bool
		expectRequests bool
	}{
		{name: "Skip enabled with a cached plugin makes no remote request", skipEnvValue: "true", cached: true},
		{name: "Skip enabled with an empty cache tries to download", skipEnvValue: "true", expectRequests: true},
		{name: "Skip disabled with a cached plugin verifies remotely", skipEnvValue: "false", cached: true, expectRequests: true},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			var requests atomic.Int32
			mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				w.WriteHeader(http.StatusNotFound)
			}))
			defer mockServer.Close()
			t.Setenv(coreutils.HomeDir, t.TempDir())
			t.Setenv("JFROG_CLI_SKIP_DEPENDENCIES_CHECKSUM_VERIFICATION", testCase.skipEnvValue)
			if testCase.cached {
				xrayLibDir, err := getXrayLibDirPathAtJfrogDependenciesDir()
				require.NoError(t, err)
				fullName, err := getXrayLibPluginFullName()
				require.NoError(t, err)
				pluginDir := filepath.Join(xrayLibDir, fullName)
				require.NoError(t, os.MkdirAll(pluginDir, 0700))
				require.NoError(t, os.WriteFile(filepath.Join(pluginDir, getXrayLibExecutableName()), []byte("cached"), 0700))
			}

			err := DownloadXrayLibPluginIfNeeded("releases-remote", &config.ServerDetails{ArtifactoryUrl: mockServer.URL + "/artifactory/"})

			assert.Equal(t, testCase.expectRequests, requests.Load() > 0)
			if testCase.expectRequests {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}
