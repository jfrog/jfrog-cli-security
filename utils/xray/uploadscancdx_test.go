package xray

import (
	"testing"

	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNoRetryDetailsDisablesHttpClientRetries(t *testing.T) {
	base, err := (&config.ServerDetails{XrayUrl: "https://xray.example.com/"}).CreateXrayAuthConfig()
	require.NoError(t, err)
	details := noRetryDetails{base}.CreateHttpClientDetails()
	require.NotEmpty(t, details.PreRetryInterceptors)
	assert.False(t, details.PreRetryInterceptors[len(details.PreRetryInterceptors)-1](), "the last interceptor must stop the retry")
}

func TestNewScanCdxManager(t *testing.T) {
	server := &config.ServerDetails{XrayUrl: "https://xray.example.com/"}
	for name, options := range map[string][]ScanCdxManagerOption{
		"default":    nil,
		"project":    {WithProjectKey("proj")},
		"no retries": {WithoutHttpRetries(), WithProjectKey("proj")},
	} {
		manager, err := NewScanCdxManager(server, options...)
		require.NoError(t, err, name)
		assert.NotNil(t, manager, name)
	}
}
