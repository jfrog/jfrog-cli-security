package cluster

import (
	"context"
	"fmt"
	scanner "github.com/jfrog/jfrog-cli-security/cbom/cluster"
	"regexp"
	"strings"

	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-cli-security/utils"
	xrayutils "github.com/jfrog/jfrog-cli-security/utils/xray"
	"github.com/jfrog/jfrog-client-go/utils/log"
	"github.com/jfrog/jfrog-client-go/xsc/services"
)

// ReasonScanNotOk is the upload reason code of a cluster that was not uploaded because its scan was not ok. The reason codes of a
// failed upload are the xrayutils.UploadReason codes; scanner.InvalidOutputReason is the code of a CBOM file that failed validation.
const ReasonScanNotOk = "scan-not-ok"

const (
	// ResultsRepoName is the Artifactory repository the CBOMs are uploaded to, at <cluster>/<scanner file name>.
	// The name has no timestamp: Xray rejects an upload to a path that already exists (400), so a rerun of an uploaded cluster fails.
	ResultsRepoName = "jf-cluster-scan"

	cbomPageType = "cbom"
)

// UploadResult is the outcome of uploading one CBOM.
type UploadResult struct {
	Uploaded bool
	// ReasonCode is set when Uploaded is false: one of the xrayutils.UploadReason codes, or scanner.InvalidOutputReason.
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

// XrayUploader implements Uploader through the Xray scan-cdx/upload route.
type XrayUploader struct {
	serverDetails *config.ServerDetails
	sender        *xrayutils.ScanCdxSender
}

// NewXrayUploader returns the production Uploader. The Xray manager is created on first use, scoped to projectKey when it is not empty.
func NewXrayUploader(serverDetails *config.ServerDetails, projectKey string) *XrayUploader {
	return &XrayUploader{serverDetails: serverDetails, sender: xrayutils.NewScanCdxSender(serverDetails, projectKey)}
}

// maxPathSegmentLength bounds the cluster name used as a path segment.
const maxPathSegmentLength = 100

var unsafePathChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// safePathSegment turns a cluster name into one safe Artifactory path segment: only [A-Za-z0-9._-] are kept,
// every other run of characters (including separators) becomes "_", leading dots and underscores are trimmed
// so the result can never be "." or "..", and the length is bounded. An empty result becomes "cluster".
// Use it for the repo_path and file_name of an upload, never the raw or printed name.
func safePathSegment(name string) string {
	segment := unsafePathChars.ReplaceAllString(name, "_")
	segment = strings.Trim(segment, "._")
	if len(segment) > maxPathSegmentLength {
		segment = strings.TrimRight(segment[:maxPathSegmentLength], "._")
	}
	if segment == "" {
		return "cluster"
	}
	return segment
}

// UploadSegment is the folder name of a cluster's artifact: the safe identity (the kubeconfig context).
// The scanner's file name carries a hash of the full context, so two identities that sanitise to the same
// folder still get different paths. Example: "prod-1".
func UploadSegment(c scanner.ClusterResult) string {
	return safePathSegment(scanner.ClusterIdentity(c))
}

func (u *XrayUploader) Upload(ctx context.Context, c scanner.ClusterResult) UploadResult {
	bom, err := scanner.ReadCbomFile(c)
	if err != nil {
		log.Debug("Reading the CBOM file failed: " + err.Error())
		return UploadResult{ReasonCode: scanner.InvalidOutputReason}
	}
	params := services.UploadScanCdxParams{
		RepoName: ResultsRepoName,
		RepoPath: UploadSegment(c),
		FileName: c.File,
		Bom:      string(bom),
	}
	resp, reason := u.sender.Upload(ctx, params)
	if reason != "" {
		return UploadResult{ReasonCode: reason}
	}
	return u.successResult(c, resp, params)
}

func (u *XrayUploader) successResult(c scanner.ClusterResult, resp *services.UploadScanCdxResponse, params services.UploadScanCdxParams) UploadResult {
	result := UploadResult{Uploaded: true, Repo: resp.Repository, Path: resp.Path}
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
