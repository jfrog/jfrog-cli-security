package cluster

import (
	"context"

	securityxray "github.com/jfrog/jfrog-cli-core/v2/utils/xray"
	"github.com/jfrog/jfrog-cli-security/jas"
	"github.com/jfrog/jfrog-cli-security/utils/artifactory"
	clientUtils "github.com/jfrog/jfrog-client-go/utils"
	"github.com/jfrog/jfrog-client-go/utils/errorutils"
	"github.com/jfrog/jfrog-client-go/xray"
)

const (
	// MinXrayVersionForClusterScan is the first Xray version that accepts the CBOM upload.
	MinXrayVersionForClusterScan = "3.155.0"
	// EntitlementFeatureId is the entitlement checked before downloading the Analyzer Manager.
	// The JAS feature is used until a dedicated CBOM feature exists.
	EntitlementFeatureId = jas.ApplicabilityFeatureId
)

// prepareScan checks entitlement, versions and the results repository, then downloads the Analyzer Manager (never falling back to 1.60.0).
func (c *ScanCommand) prepareScan(_ context.Context) error {
	xrayManager, err := securityxray.CreateXrayServiceManager(c.serverDetails, securityxray.WithScopedProjectKey(c.params.Project))
	if err != nil {
		return err
	}
	if err = CheckClusterScanPrerequisites(xrayManager); err != nil {
		return err
	}
	if err = checkResultsRepository(func() (bool, error) { return artifactory.IsRepoExists(ResultsRepoName, c.serverDetails) }); err != nil {
		return err
	}
	// The remote repository is empty: the default Analyzer Manager location is used.
	_, err = jas.DownloadCbomAnalyzerManager("", c.serverDetails)
	return err
}

// CheckClusterScanPrerequisites checks, before the Analyzer Manager is downloaded, that Xray is at least
// MinXrayVersionForClusterScan and that the Platform is entitled.
func CheckClusterScanPrerequisites(xrayManager *xray.XrayServicesManager) error {
	xrayVersion, err := xrayManager.GetVersion()
	if err != nil {
		return err
	}
	return checkClusterScanPrerequisites(xrayVersion, func() (bool, error) {
		return jas.IsEntitledForJas(xrayManager, xrayVersion)
	})
}

// checkResultsRepository fails when the repository the CBOMs are uploaded to does not exist: the command does not create it.
func checkResultsRepository(exists func() (bool, error)) error {
	found, err := exists()
	if err != nil {
		return errorutils.CheckErrorf("failed to check if the repository '%s' exists: %s", ResultsRepoName, err.Error())
	}
	if !found {
		return errorutils.CheckErrorf("the repository '%s' does not exist. Create a local generic repository named '%s' that is indexed by Xray, then run the command again", ResultsRepoName, ResultsRepoName)
	}
	return nil
}

func checkClusterScanPrerequisites(xrayVersion string, isEntitled func() (bool, error)) error {
	if err := clientUtils.ValidateMinimumVersion(clientUtils.Xray, xrayVersion, MinXrayVersionForClusterScan); err != nil {
		return errorutils.CheckErrorf("'jf cluster scan' requires Xray version %s or later, but the server runs %s", MinXrayVersionForClusterScan, xrayVersion)
	}
	entitled, err := isEntitled()
	if err != nil {
		return err
	}
	if !entitled {
		return errorutils.CheckErrorf("the JFrog Platform is not entitled to scan clusters")
	}
	return nil
}
