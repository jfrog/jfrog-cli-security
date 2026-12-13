package cluster

import (
	"context"
	"os"

	"github.com/jfrog/jfrog-client-go/utils/errorutils"
	"github.com/jfrog/jfrog-client-go/utils/io/fileutils"
)

// ScanCommand is "jf cluster scan --cbom".
type ScanCommand struct {
	params   *Params
	runner   Runner
	reader   SummaryReader
	uploader Uploader
}

func NewScanCommand(params *Params) *ScanCommand {
	return &ScanCommand{params: params}
}

func (c *ScanCommand) SetRunner(r Runner) *ScanCommand               { c.runner = r; return c }
func (c *ScanCommand) SetSummaryReader(r SummaryReader) *ScanCommand { c.reader = r; return c }
func (c *ScanCommand) SetUploader(u Uploader) *ScanCommand           { c.uploader = u; return c }

// ResolveOutputDir returns the directory the scanner writes to. When the user gave none, a CLI temp dir is created
// so the CLI always knows where summary.json is. The directory is never deleted: it holds the CBOM files.
func ResolveOutputDir(p *Params) (dir string, err error) {
	if p.OutputDir == "" {
		return fileutils.CreateTempDir()
	}
	if err = os.MkdirAll(p.OutputDir, 0o700); err != nil {
		return "", errorutils.CheckError(err)
	}
	return p.OutputDir, nil
}

// Run validates the flags, then resolves the output dir. Validation happens before anything else, so a bad command line
// never reaches the network or the Analyzer Manager.
func (c *ScanCommand) Run(ctx context.Context) error {
	if err := c.params.Validate(); err != nil {
		return err
	}
	if _, err := ResolveOutputDir(c.params); err != nil {
		return err
	}
	// T2-T4: run the scanner, read the summary, upload, report, compute the exit code.
	return errorutils.CheckErrorf("'jf cluster scan' is not implemented yet")
}
