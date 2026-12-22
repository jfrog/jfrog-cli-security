package cluster

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	scanner "github.com/jfrog/jfrog-cli-security/cbom/cluster"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-cli-core/v2/utils/coreutils"
	"github.com/jfrog/jfrog-cli-security/utils"
	"github.com/jfrog/jfrog-client-go/auth"
	clientconfig "github.com/jfrog/jfrog-client-go/config"
	"github.com/jfrog/jfrog-client-go/utils/errorutils"
	"github.com/jfrog/jfrog-client-go/utils/io/httputils"
	"github.com/jfrog/jfrog-client-go/utils/log"
	"github.com/jfrog/jfrog-client-go/xray"
	"github.com/jfrog/jfrog-client-go/xsc/services"
)

// Upload reason codes.
const (
	ReasonRejected               = "rejected"
	ReasonPermissionDenied       = "permission-denied"
	ReasonXrayVersionUnsupported = "xray-version-unsupported"
	ReasonPayloadTooLarge        = "payload-too-large"
	ReasonRateLimited            = "rate-limited"
	ReasonServerError            = "server-error"
	ReasonNetworkError           = "network-error"
	// scanner.InvalidOutputReason (summary.go) is the scan reason code of an ok cluster whose file failed validation.
	// ReasonScanNotOk is the upload reason code of a cluster that was not uploaded because its scan was not ok.
	ReasonScanNotOk = "scan-not-ok"

	// ResultsRepoName is the Artifactory repository the CBOMs are uploaded to (the Xray route accepts a fixed set of names).
	ResultsRepoName = "cli-scan-results"
	// UploadPathPrefix is the repo path prefix; a CBOM is stored under <prefix>/<cluster>-<hash>/.
	UploadPathPrefix = "jf-cluster-scan"

	cbomPageType      = "cbom"
	cbomFileExtension = ".cdx.json"
	timestampLayout   = "20060102T150405Z"
)

// UploadResult is the outcome of uploading one CBOM.
type UploadResult struct {
	Uploaded bool
	// ReasonCode is set when Uploaded is false: rejected, permission-denied, xray-version-unsupported,
	// payload-too-large, rate-limited, server-error or network-error.
	ReasonCode string
	// Repo and Path are the stored artifact location from the Xray response.
	Repo string
	Path string
	// Link is the Platform UI link; empty when it cannot be built.
	Link string
}

// Uploader uploads the unmodified bytes of one validated CBOM file through Xsc().UploadScanCdx.
// It never returns an error for an upload failure: that is reported in UploadResult.
type Uploader interface {
	Upload(ctx context.Context, cluster scanner.ClusterResult) UploadResult
}

var responseStatusPattern = regexp.MustCompile(`server response: (\d{3})`)

// uploadFunc is the Xray call; production code uses Xsc().UploadScanCdx.
type uploadFunc func(params services.UploadScanCdxParams) (*services.UploadScanCdxResponse, error)

// XrayUploader implements Uploader through the Xray scan-cdx/upload route.
type XrayUploader struct {
	serverDetails *config.ServerDetails
	upload        uploadFunc
	now           func() time.Time
	// maxAttempts bounds the attempts of one upload; only a 429 is retried (a 400 never is).
	maxAttempts int
	backoff     time.Duration
	// timeout bounds one attempt; the upload route has no context.
	timeout time.Duration

	mu   sync.Mutex
	used map[string]bool
}

// NewXrayUploader returns the production Uploader. The Xray manager is created on first use.
func NewXrayUploader(serverDetails *config.ServerDetails) *XrayUploader {
	u := &XrayUploader{
		serverDetails: serverDetails,
		now:           time.Now,
		maxAttempts:   4,
		backoff:       2 * time.Second,
		timeout:       10 * time.Minute,
		used:          map[string]bool{},
	}
	var once sync.Once
	var uploadErr error
	var send uploadFunc
	u.upload = func(params services.UploadScanCdxParams) (*services.UploadScanCdxResponse, error) {
		once.Do(func() {
			manager, err := newUploadManager(serverDetails)
			if err != nil {
				uploadErr = err
				return
			}
			send = manager.Xsc().UploadScanCdx
		})
		if uploadErr != nil {
			return nil, uploadErr
		}
		return send(params)
	}
	return u
}

// noRetryDetails stops the HTTP client from retrying a 429 or 5xx response. Without it the client retries on its own and then
// returns an error that carries no status, which would make the reason codes indistinguishable; the uploader owns the 429 backoff.
// Connection errors are still retried by the client.
type noRetryDetails struct{ auth.ServiceDetails }

func (d noRetryDetails) CreateHttpClientDetails() httputils.HttpClientDetails {
	details := d.ServiceDetails.CreateHttpClientDetails()
	details.PreRetryInterceptors = append(details.PreRetryInterceptors, func() bool { return false })
	return details
}

func newUploadManager(serverDetails *config.ServerDetails) (*xray.XrayServicesManager, error) {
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
	return xray.New(serviceConfig)
}

// UploadSegment is the path segment (folder and file name prefix) of a cluster's artifacts: the safe identity plus the
// first 6 hex chars of sha256(context + NUL + clusterName), so identities that sanitise to the same text, or a cluster
// that reports another cluster's name, never share a folder. Example: "prod-1-3fa9c1".
func UploadSegment(c scanner.ClusterResult) string {
	sum := sha256.Sum256([]byte(c.Context + "\x00" + c.ClusterName))
	return SafePathSegment(scanner.ClusterIdentity(c)) + "-" + hex.EncodeToString(sum[:])[:6]
}

// uniqueFileName returns <segment>-<UTC>.cdx.json, with a numeric suffix when the same name was already used in this run.
func (u *XrayUploader) uniqueFileName(segment string) string {
	stamp := u.now().UTC().Format(timestampLayout)
	u.mu.Lock()
	defer u.mu.Unlock()
	for i := 1; ; i++ {
		name := fmt.Sprintf("%s-%s%s", segment, stamp, cbomFileExtension)
		if i > 1 {
			name = fmt.Sprintf("%s-%s-%d%s", segment, stamp, i, cbomFileExtension)
		}
		if key := segment + "/" + name; !u.used[key] {
			u.used[key] = true
			return name
		}
	}
}

func (u *XrayUploader) Upload(ctx context.Context, c scanner.ClusterResult) UploadResult {
	bom, err := scanner.ReadCbomFile(c)
	if err != nil {
		log.Debug("Reading the CBOM file failed: " + err.Error())
		return UploadResult{ReasonCode: scanner.InvalidOutputReason}
	}
	segment := UploadSegment(c)
	params := services.UploadScanCdxParams{
		RepoName: ResultsRepoName,
		RepoPath: UploadPathPrefix + "/" + segment,
		FileName: u.uniqueFileName(segment),
		Bom:      string(bom),
	}
	var lastReason string
	for attempt := 1; attempt <= u.maxAttempts; attempt++ {
		resp, err := u.attempt(ctx, params)
		if err == nil {
			return u.successResult(c, resp, params)
		}
		lastReason = classifyUploadError(err)
		log.Debug(fmt.Sprintf("Upload attempt %d failed (%s): %s", attempt, lastReason, utils.Sanitize(err.Error())))
		if lastReason != ReasonRateLimited {
			return UploadResult{ReasonCode: lastReason}
		}
		if attempt < u.maxAttempts {
			select {
			case <-time.After(u.backoff << (attempt - 1)):
			case <-ctx.Done():
				return UploadResult{ReasonCode: ReasonRateLimited}
			}
		}
	}
	// Still rate limited after the backoff: reported as a server error.
	return UploadResult{ReasonCode: ReasonServerError}
}

func (u *XrayUploader) attempt(ctx context.Context, params services.UploadScanCdxParams) (*services.UploadScanCdxResponse, error) {
	type outcome struct {
		resp *services.UploadScanCdxResponse
		err  error
	}
	done := make(chan outcome, 1)
	go func() {
		resp, err := u.upload(params)
		done <- outcome{resp, err}
	}()
	timer := time.NewTimer(u.timeout)
	defer timer.Stop()
	select {
	case o := <-done:
		if o.err == nil && o.resp == nil {
			return nil, errorutils.CheckErrorf("empty upload response")
		}
		return o.resp, o.err
	case <-timer.C:
		return nil, fmt.Errorf("upload timed out after %s", u.timeout)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (u *XrayUploader) successResult(c scanner.ClusterResult, resp *services.UploadScanCdxResponse, params services.UploadScanCdxParams) UploadResult {
	result := UploadResult{Uploaded: true, Repo: utils.Sanitize(resp.Repository), Path: utils.SanitizeText(resp.Path, utils.MaxPrintedTextRunes)}
	if resp.Path == "" || u.serverDetails == nil || u.serverDetails.Url == "" {
		return result
	}
	result.Link = utils.BuildRepositoryScansListLink(utils.RepositoryScansListLink{
		BaseUrl:      u.serverDetails.Url,
		Repo:         resp.Repository,
		ArtifactPath: resp.Path,
		PackageID:    fmt.Sprintf("generic://sha256:%s/%s", c.SHA256, params.FileName),
		PageType:     cbomPageType,
	})
	return result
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
	switch {
	case status == 0:
		return ReasonNetworkError
	case status == http.StatusBadRequest:
		return ReasonRejected
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return ReasonPermissionDenied
	case status == http.StatusNotFound:
		return ReasonXrayVersionUnsupported
	case status == http.StatusRequestEntityTooLarge:
		return ReasonPayloadTooLarge
	case status == http.StatusTooManyRequests:
		return ReasonRateLimited
	}
	return ReasonServerError
}
