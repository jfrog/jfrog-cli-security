package cbom

import (
	"github.com/jfrog/gofrog/version"
	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-cli-security/jas"
	"github.com/jfrog/jfrog-client-go/utils/errorutils"
)

// MinAnalyzerManagerVersion is the first Analyzer Manager version that contains the CBOM scan commands (cluster-cbom).
// The value is provisional until the release that ships them. The default Analyzer Manager version in package jas
// changes only at release, so before that the commands run only with JFROG_CLI_ANALYZER_MANAGER_VERSION pinned to a build that has them.
const MinAnalyzerManagerVersion = "1.68.0"

// CheckAnalyzerManagerVersion refuses an Analyzer Manager version that has no CBOM scan command.
func CheckAnalyzerManagerVersion(amVersion string) error {
	if version.NewVersion(amVersion).AtLeast(MinAnalyzerManagerVersion) {
		return nil
	}
	return errorutils.CheckErrorf("the CBOM scan requires Analyzer Manager version %s or later, but version %s is selected. Set %s to a version that has the CBOM scan command",
		MinAnalyzerManagerVersion, amVersion, jas.JfrogCliAnalyzerManagerVersionEnvVariable)
}

// DownloadAnalyzerManager downloads the Analyzer Manager for a CBOM scan. Unlike jas.DownloadAnalyzerManagerIfNeeded it
// never falls back to the last unencrypted version (1.60.0), which has no CBOM scan command: a failure is returned.
func DownloadAnalyzerManager(remoteRepo string, serverDetails *config.ServerDetails) (amVersion string, err error) {
	amVersion = jas.GetAnalyzerManagerVersion()
	if err = CheckAnalyzerManagerVersion(amVersion); err != nil {
		return "", err
	}
	analyzerManagerDir, err := jas.GetAnalyzerManagerDirAbsolutePath()
	if err != nil {
		return "", err
	}
	if err = jas.DownloadEncryptedAnalyzerManagerIfNeeded(amVersion, analyzerManagerDir, remoteRepo, serverDetails, "", 0); err != nil {
		return "", errorutils.CheckErrorf("failed to download Analyzer Manager %s: %s. Check the JAS entitlement and the connection to Xray", amVersion, err.Error())
	}
	return amVersion, nil
}
