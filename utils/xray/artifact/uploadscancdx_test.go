package artifact

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-client-go/utils/errorutils"
	"github.com/jfrog/jfrog-client-go/xsc/services"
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

// stubSender returns a sender whose Xray call answers with the given errors in turn (nil is success), then success.
func stubSender(calls *int, errs ...error) *ScanCdxSender {
	return &ScanCdxSender{
		MaxAttempts: 3, Backoff: time.Millisecond, Timeout: time.Second,
		upload: func(services.UploadScanCdxParams) (*services.UploadScanCdxResponse, error) {
			defer func() { *calls++ }()
			if *calls < len(errs) && errs[*calls] != nil {
				return nil, errs[*calls]
			}
			return &services.UploadScanCdxResponse{Repository: "r", Path: "p/f.cdx.json"}, nil
		},
	}
}

func statusError(status int) error {
	return &errorutils.HttpResponseError{StatusCode: status}
}

func TestScanCdxSenderReasonCodes(t *testing.T) {
	for status, want := range map[int]string{
		400: UploadReasonRejected, 401: UploadReasonPermissionDenied, 403: UploadReasonPermissionDenied, 404: UploadReasonXrayVersionUnsupported,
		413: UploadReasonPayloadTooLarge, 500: UploadReasonServerError, 503: UploadReasonServerError,
	} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls int
			resp, reason := stubSender(&calls, statusError(status)).Upload(context.Background(), services.UploadScanCdxParams{})
			assert.Nil(t, resp)
			assert.Equal(t, want, reason)
			assert.Equal(t, 1, calls, "only a 429 is retried")
		})
	}
	var calls int
	_, reason := stubSender(&calls, errors.New("dial tcp: connection refused")).Upload(context.Background(), services.UploadScanCdxParams{})
	assert.Equal(t, UploadReasonNetworkError, reason)
	calls = 0
	_, reason = stubSender(&calls, errors.New("server response: 403 Forbidden")).Upload(context.Background(), services.UploadScanCdxParams{})
	assert.Equal(t, UploadReasonPermissionDenied, reason, "the status is read from the message when the error carries none")
}

func TestScanCdxSenderRetriesOnlyATooManyRequests(t *testing.T) {
	var calls int
	resp, reason := stubSender(&calls, statusError(429), statusError(429)).Upload(context.Background(), services.UploadScanCdxParams{})
	require.Empty(t, reason)
	assert.Equal(t, "p/f.cdx.json", resp.Path)
	assert.Equal(t, 3, calls)

	calls = 0
	_, reason = stubSender(&calls, statusError(429), statusError(429), statusError(429)).Upload(context.Background(), services.UploadScanCdxParams{})
	assert.Equal(t, UploadReasonServerError, reason, "still rate limited after the last attempt")
	assert.Equal(t, 3, calls)
}

func TestScanCdxSenderTimesOutAnAttempt(t *testing.T) {
	hang := make(chan struct{})
	defer close(hang)
	s := &ScanCdxSender{MaxAttempts: 1, Timeout: 50 * time.Millisecond, upload: func(services.UploadScanCdxParams) (*services.UploadScanCdxResponse, error) {
		<-hang
		return nil, nil
	}}
	_, reason := s.Upload(context.Background(), services.UploadScanCdxParams{})
	assert.Equal(t, UploadReasonNetworkError, reason)
}
