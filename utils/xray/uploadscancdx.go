package xray

import (
	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-cli-core/v2/utils/coreutils"
	securityxray "github.com/jfrog/jfrog-cli-core/v2/utils/xray"
	"github.com/jfrog/jfrog-client-go/auth"
	clientconfig "github.com/jfrog/jfrog-client-go/config"
	"github.com/jfrog/jfrog-client-go/utils/io/httputils"
	"github.com/jfrog/jfrog-client-go/xray"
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
