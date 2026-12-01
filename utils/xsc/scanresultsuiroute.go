package xsc

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	xrayutils "github.com/jfrog/jfrog-cli-core/v2/utils/xray"
	clientutils "github.com/jfrog/jfrog-client-go/utils"
	"github.com/jfrog/jfrog-client-go/utils/errorutils"
	"github.com/jfrog/jfrog-client-go/utils/log"
	xscServices "github.com/jfrog/jfrog-client-go/xsc/services"
)

// Xray creates the git record the route resolves only when it persists the uploaded results, which can happen after
// the artifact scan started. Until then the route answers 404 (first scan) or with the record of a previous upload
// (re-scan of the same commit), so the call is retried for a bounded time.
var (
	UiRoutePollingInterval = 5 * time.Second
	UiRoutePollingTimeout  = time.Minute
)

type ScanResultsUiRouteParams struct {
	XrayVersion            string
	ServerDetails          *config.ServerDetails
	ProjectKey             string
	GitContext             *xscServices.XscGitInfoContext
	ScanResultArtifactPath string
}

func GetScanResultsUiRoute(params *ScanResultsUiRouteParams) (string, error) {
	if err := clientutils.ValidateMinimumVersion(clientutils.Xray, params.XrayVersion, xscServices.GetUIRouteAPIMinXrayVersion); err != nil {
		log.Debug(fmt.Sprintf("Getting scan results UI route is not supported on your current Xray version. %s", err.Error()))
		return "", nil
	}
	if params.GitContext == nil || params.ServerDetails == nil {
		log.Verbose("No git context or server details provided, skipping getting scan results UI route")
		return "", nil
	}

	xscService, err := CreateXscService(params.ServerDetails, xrayutils.WithScopedProjectKey(params.ProjectKey))
	if err != nil {
		return "", fmt.Errorf("failed to create XSC service: %w", err)
	}

	var url string
	var lastErr error
	retryExecutor := clientutils.RetryExecutor{
		MaxRetries:               int(UiRoutePollingTimeout / UiRoutePollingInterval),
		RetriesIntervalMilliSecs: int(UiRoutePollingInterval.Milliseconds()),
		LogMsgPrefix:             "Waiting for scan results UI route...",
		// The handler returns no error, to keep the executor's per-attempt log at debug level (the error is kept in lastErr).
		ExecutionHandler: func() (shouldRetry bool, _ error) {
			resp, err := xscService.GetScanResultsUIRoute(params.GitContext)
			if err != nil {
				var httpErr *errorutils.HttpResponseError
				shouldRetry = errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusNotFound
				url, lastErr = "", fmt.Errorf("failed to get scan results UI route: %w", err)
				return
			}
			if params.ScanResultArtifactPath != "" && resp.Path != params.ScanResultArtifactPath {
				// The record of a previous upload, the new one is not persisted yet.
				url, lastErr = "", fmt.Errorf("scan result artifact path '%s' does not match the expected path '%s'", resp.Path, params.ScanResultArtifactPath)
				return true, nil
			}
			url, lastErr = resp.Url, nil
			return
		},
	}
	execErr := retryExecutor.Execute()
	if lastErr != nil {
		// Also on timeout: report the last response from Xray and not the executor's generic timeout error.
		return "", lastErr
	}
	return url, execErr
}
