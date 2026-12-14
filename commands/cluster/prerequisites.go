package cluster

import (
	"context"

	securityxray "github.com/jfrog/jfrog-cli-core/v2/utils/xray"
	"github.com/jfrog/jfrog-cli-security/cbom"
	"github.com/jfrog/jfrog-cli-security/jas"
	clientUtils "github.com/jfrog/jfrog-client-go/utils"
	"github.com/jfrog/jfrog-client-go/utils/errorutils"
	"github.com/jfrog/jfrog-client-go/xray"
)

const (
	// MinXrayVersionForClusterScan is the first Xray version that accepts the CBOM upload.
	MinXrayVersionForClusterScan = "3.155.0"
	// EntitlementFeatureId is the entitlement checked before downloading the Analyzer Manager.
	// PLACEHOLDER: the final feature name is an open question (HLD Q4); the JAS feature is used until then.
	EntitlementFeatureId = jas.ApplicabilityFeatureId
)

// prepareScan checks entitlement and versions, then downloads the Analyzer Manager (never falling back to 1.60.0).
func (c *ScanCommand) prepareScan(_ context.Context) error {
	xrayManager, err := securityxray.CreateXrayServiceManager(c.serverDetails)
	if err != nil {
		return err
	}
	if err = CheckClusterScanPrerequisites(xrayManager); err != nil {
		return err
	}
	// The remote repository is empty: the default Analyzer Manager location is used.
	_, err = cbom.DownloadAnalyzerManager("", c.serverDetails)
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

func checkClusterScanPrerequisites(xrayVersion string, isEntitled func() (bool, error)) error {
	if err := clientUtils.ValidateMinimumVersion(clientUtils.Xray, xrayVersion, MinXrayVersionForClusterScan); err != nil {
		return errorutils.CheckErrorf("'jf cluster scan' requires Xray version %s or later, but the server runs %s", MinXrayVersionForClusterScan, xrayVersion)
	}
	entitled, err := isEntitled()
	if err != nil {
		return err
	}
	if !entitled {
		return errorutils.CheckErrorf("the JFrog Platform is not entitled to scan clusters (feature %s)", EntitlementFeatureId)
	}
	return nil
}
