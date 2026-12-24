package conversion

import (
	"testing"

	"github.com/jfrog/jfrog-cli-security/utils"
	"github.com/jfrog/jfrog-cli-security/utils/formats/violationutils"
	"github.com/jfrog/jfrog-cli-security/utils/results"
	"github.com/stretchr/testify/assert"
)

// Clean scan (watches configured, zero violations) must still yield a SARIF run so that
// GitHub Code Scanning can close previously reported alerts.
func TestCleanViolationScanProducesSarifRun(t *testing.T) {
	cmdResults := results.NewCommandResults(utils.SourceCode)
	cmdResults.ResultContext = results.ResultContext{GitRepoHttpsCloneUrl: "https://github.com/o/r.git"}
	cmdResults.NewScanResults(results.ScanTarget{Target: t.TempDir()})
	cmdResults.SetViolations(0, violationutils.Violations{})

	report, err := NewCommandResultsConvertor(ResultConvertParams{HasViolationContext: cmdResults.HasViolationContext()}).ConvertToSarif(cmdResults)
	assert.NoError(t, err)
	assert.NotEmpty(t, report.Runs, "no SARIF runs for a clean scan with violation context")
}
