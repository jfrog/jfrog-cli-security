package cluster

import (
	"github.com/jfrog/gofrog/version"
	"github.com/jfrog/jfrog-cli-security/jas"
	"github.com/jfrog/jfrog-client-go/utils/errorutils"
)

// MinAnalyzerManagerVersion is the first Analyzer Manager version that contains the cluster-cbom command.
// The value is provisional until the release that ships it. The default Analyzer Manager version changes only at release,
// so before that the command runs only with JFROG_CLI_ANALYZER_MANAGER_VERSION pinned to a build that has it.
const MinAnalyzerManagerVersion = "1.68.0"

// Exit codes the Analyzer Manager reports for the cluster-cbom command itself, besides the ones it shares with the other
// scanners (jas.NotEntitledExitCode, jas.UnsupportedCommandExitCode, jas.UnsupportedOsExitCode).
const (
	amOtherFailureExitCode = 51
	amNoScannerExitCode    = 52
	// amHandshakeUnavailableExitCode: the Analyzer Manager could not generate the handshake key the scanner requires; no scan started.
	amHandshakeUnavailableExitCode = 54
)

// CheckAnalyzerManagerVersion refuses an Analyzer Manager version that has no cluster-cbom command.
func CheckAnalyzerManagerVersion(amVersion string) error {
	if version.NewVersion(amVersion).AtLeast(MinAnalyzerManagerVersion) {
		return nil
	}
	return errorutils.CheckErrorf("the cluster scan requires Analyzer Manager version %s or later, but version %s is selected. Set %s to a version that has the cluster-cbom command",
		MinAnalyzerManagerVersion, amVersion, jas.AnalyzerManagerVersionEnvVariable)
}

// analyzerManagerExitCodeError returns the error for an exit code that the Analyzer Manager itself reports, and nil for any
// other code (which is the scanner's own code, or unknown: the caller decides). Unlike the JAS scanners, which skip a scan
// the Platform is not entitled to, exit code 31 is never success here.
func analyzerManagerExitCodeError(exitCode int) error {
	switch exitCode {
	case jas.NotEntitledExitCode:
		return errorutils.CheckErrorf("the JFrog Platform is not entitled to run the %s (Analyzer Manager exit code %d). Check the subscription and the Xray configuration", scanName, exitCode)
	case jas.UnsupportedCommandExitCode:
		return errorutils.CheckErrorf("this Analyzer Manager version does not support the %s command (exit code %d); version %s or later is required", scanName, exitCode, MinAnalyzerManagerVersion)
	case jas.UnsupportedOsExitCode:
		return errorutils.CheckErrorf("the %s is not supported on this operating system (Analyzer Manager exit code %d)", scanName, exitCode)
	case amOtherFailureExitCode:
		return errorutils.CheckErrorf("the Analyzer Manager failed to run the %s (exit code %d). Run with JFROG_CLI_LOG_LEVEL=DEBUG for details", scanName, exitCode)
	case amHandshakeUnavailableExitCode:
		return errorutils.CheckErrorf("the Analyzer Manager could not start the scanner of the %s: its handshake key is unavailable in this build (exit code %d). Use an official Analyzer Manager release", scanName, exitCode)
	case amNoScannerExitCode:
		return errorutils.CheckErrorf("there is no scanner for the %s on this platform (Analyzer Manager exit code %d)", scanName, exitCode)
	}
	return nil
}
