package cluster

import (
	"context"
	"os"

	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	securityxray "github.com/jfrog/jfrog-cli-core/v2/utils/xray"
	scanner "github.com/jfrog/jfrog-cli-security/cbom/cluster"
	"github.com/jfrog/jfrog-cli-security/jas"
	clientUtils "github.com/jfrog/jfrog-client-go/utils"
	"github.com/jfrog/jfrog-client-go/utils/errorutils"
	"github.com/jfrog/jfrog-client-go/xray"
)

const (
	// MinXrayVersionForClusterScan is the first Xray version that accepts the CBOM upload.
	MinXrayVersionForClusterScan = "3.155.0"
	// MinAnalyzerManagerVersion is the first Analyzer Manager version that contains the cluster-cbom command.
	// The value is provisional until the release that ships it. The default Analyzer Manager version changes only at release,
	// so before that the command runs only with JFROG_CLI_ANALYZER_MANAGER_VERSION pinned to a build that has it.
	MinAnalyzerManagerVersion = "1.68.0"
	// EntitlementFeatureId is the entitlement checked before downloading the Analyzer Manager.
	// The JAS feature is used until a dedicated CBOM feature exists.
	EntitlementFeatureId = jas.ApplicabilityFeatureId
)

// prepareScan checks entitlement and versions, then downloads (or, with a local Analyzer Manager path, only checks the binary exists) the Analyzer Manager (refusing a version that has no cluster-cbom command).
func (c *ScanCommand) prepareScan(_ context.Context) error {
	xrayManager, err := securityxray.CreateXrayServiceManager(c.serverDetails, securityxray.WithScopedProjectKey(c.params.Project))
	if err != nil {
		return err
	}
	if err = CheckClusterScanPrerequisites(xrayManager); err != nil {
		return err
	}
	if c.params.AnalyzerManagerPath != "" {
		// A local Analyzer Manager is used as is: nothing is downloaded and its version is not checked.
		return checkLocalAnalyzerManager(c.params.AnalyzerManagerPath)
	}
	return downloadAnalyzerManager(c.serverDetails)
}

// downloadAnalyzerManager downloads the Analyzer Manager like the other scans do (the remote repository is empty: the default
// location is used), and checks that the version that ends up selected has the cluster-cbom command. The check runs before the
// download for the selected version, and after it for the version returned: the download falls back to the last unencrypted
// version (1.60.0) when the selected one cannot be retrieved, and that version has no cluster-cbom command.
func downloadAnalyzerManager(serverDetails *config.ServerDetails) error {
	if err := CheckAnalyzerManagerVersion(jas.GetAnalyzerManagerVersion()); err != nil {
		return err
	}
	amVersion, err := jas.DownloadAnalyzerManagerIfNeeded("", serverDetails, "", 0)
	if err != nil {
		return err
	}
	return CheckAnalyzerManagerVersion(amVersion)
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

// checkLocalAnalyzerManager fails when the path of the local Analyzer Manager is not an existing file.
func checkLocalAnalyzerManager(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return errorutils.CheckErrorf("the Analyzer Manager path '%s' is not usable: %s", path, err.Error())
	}
	if info.IsDir() {
		return errorutils.CheckErrorf("the Analyzer Manager path '%s' is a directory, expected the binary", path)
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

// CheckAnalyzerManagerVersion refuses an Analyzer Manager version that has no cluster-cbom command.
func CheckAnalyzerManagerVersion(amVersion string) error {
	return jas.CheckAnalyzerManagerVersion(amVersion, MinAnalyzerManagerVersion, scanner.ScanName)
}
