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
	"strings"
	"sync"
	"time"

	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-cli-security/utils"
	xrayutils "github.com/jfrog/jfrog-cli-security/utils/xray"
	"github.com/jfrog/jfrog-client-go/utils/errorutils"
	"github.com/jfrog/jfrog-client-go/utils/log"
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

	// ResultsRepoName is the Artifactory repository the CBOMs are uploaded to, at <cluster>-<hash>/<scanner file name>.
	// The name has no timestamp, so a rerun replaces the cluster's previous artifact.
	ResultsRepoName = "jf-cluster-scan"

	cbomPageType = "cbom"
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
	// maxAttempts bounds the attempts of one upload; only a 429 is retried (a 400 never is).
	maxAttempts int
	backoff     time.Duration
	// timeout bounds one attempt; the upload route has no context.
	timeout time.Duration
}

// NewXrayUploader returns the production Uploader. The Xray manager is created on first use, scoped to projectKey when it is not empty.
func NewXrayUploader(serverDetails *config.ServerDetails, projectKey string) *XrayUploader {
	u := &XrayUploader{
		serverDetails: serverDetails,
		maxAttempts:   4,
		backoff:       2 * time.Second,
		timeout:       10 * time.Minute,
	}
	var once sync.Once
	var uploadErr error
	var send uploadFunc
	u.upload = func(params services.UploadScanCdxParams) (*services.UploadScanCdxResponse, error) {
		once.Do(func() {
			manager, err := xrayutils.NewScanCdxManager(serverDetails, xrayutils.WithProjectKey(projectKey), xrayutils.WithoutHttpRetries())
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

// maxPathSegmentLength bounds the cluster name used as a path segment.
const maxPathSegmentLength = 100

var unsafePathChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// safePathSegment turns a cluster name into one safe Artifactory path segment: only [A-Za-z0-9._-] are kept,
// every other run of characters (including separators) becomes "_", leading dots and underscores are trimmed
// so the result can never be "." or "..", and the length is bounded. An empty result becomes "cluster".
// Use it for the repo_path and file_name of an upload, never the raw or printed name.
func safePathSegment(name string) string {
	segment := unsafePathChars.ReplaceAllString(utils.Sanitize(name), "_")
	segment = strings.Trim(segment, "._")
	if len(segment) > maxPathSegmentLength {
		segment = strings.TrimRight(segment[:maxPathSegmentLength], "._")
	}
	if segment == "" {
		return "cluster"
	}
	return segment
}

// UploadSegment is the folder name of a cluster's artifact: the safe identity plus the
// first 6 hex chars of sha256(context + NUL + clusterName), so identities that sanitise to the same text, or a cluster
// that reports another cluster's name, never share a folder. Example: "prod-1-3fa9c1".
func UploadSegment(c scanner.ClusterResult) string {
	sum := sha256.Sum256([]byte(c.Context + "\x00" + c.ClusterName))
	return safePathSegment(scanner.ClusterIdentity(c)) + "-" + hex.EncodeToString(sum[:])[:6]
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
		RepoPath: segment,
		FileName: c.File,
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
	switch status {
	case 0:
		return ReasonNetworkError
	case http.StatusBadRequest:
		return ReasonRejected
	case http.StatusUnauthorized, http.StatusForbidden:
		return ReasonPermissionDenied
	case http.StatusNotFound:
		return ReasonXrayVersionUnsupported
	case http.StatusRequestEntityTooLarge:
		return ReasonPayloadTooLarge
	case http.StatusTooManyRequests:
		return ReasonRateLimited
	}
	return ReasonServerError
}
