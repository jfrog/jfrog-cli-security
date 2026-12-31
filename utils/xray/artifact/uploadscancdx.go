package artifact

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-cli-core/v2/utils/coreutils"
	securityxray "github.com/jfrog/jfrog-cli-core/v2/utils/xray"
	"github.com/jfrog/jfrog-client-go/auth"
	clientconfig "github.com/jfrog/jfrog-client-go/config"
	"github.com/jfrog/jfrog-client-go/utils/errorutils"
	"github.com/jfrog/jfrog-client-go/utils/io/httputils"
	"github.com/jfrog/jfrog-client-go/utils/log"
	"github.com/jfrog/jfrog-client-go/xray"
	"github.com/jfrog/jfrog-client-go/xsc/services"
)

// ScanCdxManagerOption customises the Xray manager that NewScanCdxManager returns.
type ScanCdxManagerOption func(*scanCdxManagerConfig)

type scanCdxManagerConfig struct {
	projectKey string
	noRetry    bool
}

// WithProjectKey scopes the upload to a project.
func WithProjectKey(projectKey string) ScanCdxManagerOption {
	return func(c *scanCdxManagerConfig) { c.projectKey = projectKey }
}

// WithoutHttpRetries stops the HTTP client from retrying a 429 or 5xx response, so the caller sees the status and owns the backoff.
// Without it the client retries on its own and then returns an error that carries no status.
// Connection errors are still retried by the client.
func WithoutHttpRetries() ScanCdxManagerOption {
	return func(c *scanCdxManagerConfig) { c.noRetry = true }
}

// NewScanCdxManager returns the Xray manager used to upload a CycloneDX document with Xsc().UploadScanCdx.
func NewScanCdxManager(serverDetails *config.ServerDetails, options ...ScanCdxManagerOption) (*xray.XrayServicesManager, error) {
	cfg := scanCdxManagerConfig{}
	for _, option := range options {
		option(&cfg)
	}
	if !cfg.noRetry {
		return securityxray.CreateXrayServiceManager(serverDetails, securityxray.WithScopedProjectKey(cfg.projectKey))
	}
	certsPath, err := coreutils.GetJfrogCertsDir()
	if err != nil {
		return nil, err
	}
	xrayDetails, err := serverDetails.CreateXrayAuthConfig()
	if err != nil {
		return nil, err
	}
	serviceConfig, err := clientconfig.NewConfigBuilder().
		SetServiceDetails(noRetryDetails{xrayDetails}).
		SetCertificatesPath(certsPath).
		SetInsecureTls(serverDetails.InsecureTls).
		Build()
	if err != nil {
		return nil, err
	}
	manager, err := xray.New(serviceConfig)
	if err != nil {
		return nil, err
	}
	securityxray.WithScopedProjectKey(cfg.projectKey)(manager)
	return manager, nil
}

type noRetryDetails struct{ auth.ServiceDetails }

func (d noRetryDetails) CreateHttpClientDetails() httputils.HttpClientDetails {
	details := d.ServiceDetails.CreateHttpClientDetails()
	details.PreRetryInterceptors = append(details.PreRetryInterceptors, func() bool { return false })
	return details
}

// Reason codes of a failed ScanCdxSender upload.
const (
	UploadReasonRejected               = "rejected"
	UploadReasonPermissionDenied       = "permission-denied"
	UploadReasonXrayVersionUnsupported = "xray-version-unsupported"
	UploadReasonPayloadTooLarge        = "payload-too-large"
	UploadReasonRateLimited            = "rate-limited"
	UploadReasonServerError            = "server-error"
	UploadReasonNetworkError           = "network-error"
)

var responseStatusPattern = regexp.MustCompile(`server response: (\d{3})`)

// uploadFunc is the Xray call; production code uses Xsc().UploadScanCdx.
type uploadFunc func(params services.UploadScanCdxParams) (*services.UploadScanCdxResponse, error)

// ScanCdxSender uploads a CycloneDX document through Xsc().UploadScanCdx, as is: it adds what that route needs around the single
// call. The route has no context, so one attempt is bounded by a timeout. Only a 429 is retried, with a backoff (a 400, for example
// an artifact that already exists, never is). A failure is reported as a reason code, so a caller can show it without the raw error.
type ScanCdxSender struct {
	upload uploadFunc
	// MaxAttempts bounds the attempts of one upload.
	MaxAttempts int
	// Backoff is the wait before the second attempt; it doubles for each next one.
	Backoff time.Duration
	// Timeout bounds one attempt.
	Timeout time.Duration
}

// NewScanCdxSender returns a sender for serverDetails, scoped to projectKey when it is not empty. The Xray manager is created on
// first use, without HTTP retries (so the status of a 429 or 5xx reaches the sender, which owns the backoff).
func NewScanCdxSender(serverDetails *config.ServerDetails, projectKey string) *ScanCdxSender {
	s := &ScanCdxSender{MaxAttempts: 4, Backoff: 2 * time.Second, Timeout: 10 * time.Minute}
	var once sync.Once
	var managerErr error
	var send uploadFunc
	s.upload = func(params services.UploadScanCdxParams) (*services.UploadScanCdxResponse, error) {
		once.Do(func() {
			manager, err := NewScanCdxManager(serverDetails, WithProjectKey(projectKey), WithoutHttpRetries())
			if err != nil {
				managerErr = err
				return
			}
			send = manager.Xsc().UploadScanCdx
		})
		if managerErr != nil {
			return nil, managerErr
		}
		return send(params)
	}
	return s
}

// Upload sends params and returns the stored artifact location. On failure the response is nil and reason is one of the UploadReason
// codes; the error itself is logged at Debug level.
func (s *ScanCdxSender) Upload(ctx context.Context, params services.UploadScanCdxParams) (resp *services.UploadScanCdxResponse, reason string) {
	for attempt := 1; attempt <= s.MaxAttempts; attempt++ {
		resp, err := s.attempt(ctx, params)
		if err == nil {
			return resp, ""
		}
		reason = classifyUploadError(err)
		log.Debug(fmt.Sprintf("Upload attempt %d failed (%s): %s", attempt, reason, err.Error()))
		if reason != UploadReasonRateLimited {
			return nil, reason
		}
		if attempt < s.MaxAttempts {
			select {
			case <-time.After(s.Backoff << (attempt - 1)):
			case <-ctx.Done():
				return nil, UploadReasonRateLimited
			}
		}
	}
	// Still rate limited after the backoff: reported as a server error.
	return nil, UploadReasonServerError
}

func (s *ScanCdxSender) attempt(ctx context.Context, params services.UploadScanCdxParams) (*services.UploadScanCdxResponse, error) {
	type outcome struct {
		resp *services.UploadScanCdxResponse
		err  error
	}
	done := make(chan outcome, 1)
	go func() {
		resp, err := s.upload(params)
		done <- outcome{resp, err}
	}()
	timer := time.NewTimer(s.Timeout)
	defer timer.Stop()
	select {
	case o := <-done:
		if o.err == nil && o.resp == nil {
			return nil, errorutils.CheckErrorf("empty upload response")
		}
		return o.resp, o.err
	case <-timer.C:
		return nil, fmt.Errorf("upload timed out after %s", s.Timeout)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// classifyUploadError maps an upload error to a reason code. Xray returns bare status codes on this route.
func classifyUploadError(err error) string {
	status := 0
	var httpErr *errorutils.HttpResponseError
	if errors.As(err, &httpErr) {
		status = httpErr.StatusCode
	} else if m := responseStatusPattern.FindStringSubmatch(err.Error()); m != nil {
		status, _ = strconv.Atoi(m[1])
	}
	switch status {
	case 0:
		return UploadReasonNetworkError
	case http.StatusBadRequest:
		return UploadReasonRejected
	case http.StatusUnauthorized, http.StatusForbidden:
		return UploadReasonPermissionDenied
	case http.StatusNotFound:
		return UploadReasonXrayVersionUnsupported
	case http.StatusRequestEntityTooLarge:
		return UploadReasonPayloadTooLarge
	case http.StatusTooManyRequests:
		return UploadReasonRateLimited
	}
	return UploadReasonServerError
}
