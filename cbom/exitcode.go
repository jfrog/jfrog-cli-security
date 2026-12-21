package cbom

import (
	"github.com/jfrog/jfrog-cli-security/jas"
	"github.com/jfrog/jfrog-client-go/utils/errorutils"
)

// Exit codes of the Analyzer Manager CBOM commands (besides the ones shared with the other scanners, exported by package jas).
const (
	otherFailureExitCode = 51
	noScannerExitCode    = 52
	// handshakeUnavailableExitCode: the Analyzer Manager could not generate the handshake key the scanner requires; no scan started.
	handshakeUnavailableExitCode = 54
	// 110-114: the scanner ran; the outcome is in the scanner's summary file.
	scannerRanMinExitCode = 110
	scannerRanMaxExitCode = 114
)

// ClassifyExitCode maps the Analyzer Manager exit code to the orchestrator's decision. scannerRan is true when
// the scanner ran and its summary must be read (0 and 110-114). Every other code is a hard error; exit 31 is never success.
func ClassifyExitCode(exitCode int) (scannerRan bool, err error) {
	switch {
	case exitCode == 0 || (exitCode >= scannerRanMinExitCode && exitCode <= scannerRanMaxExitCode):
		return true, nil
	case exitCode == jas.NotEntitledExitCode:
		return false, errorutils.CheckErrorf("the JFrog Platform is not entitled to scan clusters (Analyzer Manager exit code %d). Check the subscription and the Xray configuration", exitCode)
	case exitCode == jas.UnsupportedCommandExitCode:
		return false, errorutils.CheckErrorf("this Analyzer Manager version does not support the CBOM scan command (exit code %d); version %s or later is required", exitCode, MinAnalyzerManagerVersion)
	case exitCode == jas.UnsupportedOsExitCode:
		return false, errorutils.CheckErrorf("the cluster scan is not supported on this operating system (Analyzer Manager exit code %d)", exitCode)
	case exitCode == otherFailureExitCode:
		return false, errorutils.CheckErrorf("the Analyzer Manager failed to run the cluster scan (exit code %d). Run with JFROG_CLI_LOG_LEVEL=DEBUG for details", exitCode)
	case exitCode == handshakeUnavailableExitCode:
		return false, errorutils.CheckErrorf("the Analyzer Manager could not start the cluster scanner: its handshake key is unavailable in this build (exit code %d). Use an official Analyzer Manager release", exitCode)
	case exitCode == noScannerExitCode:
		return false, errorutils.CheckErrorf("there is no cluster scanner for this platform (Analyzer Manager exit code %d)", exitCode)
	}
	return false, errorutils.CheckErrorf("the Analyzer Manager exited with unexpected exit code %d", exitCode)
}
