package cluster

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-client-go/utils/errorutils"
	"github.com/jfrog/jfrog-client-go/utils/io/fileutils"
	"github.com/jfrog/jfrog-client-go/utils/log"
)

// ScanCommand is "jf cluster scan --cbom".
type ScanCommand struct {
	params   *Params
	runner   Runner
	reader   SummaryReader
	uploader Uploader
	prereqs  Prerequisites
	// serverDetails are handed to the runner. stdout receives the single JSON summary; everything else goes to the logger (stderr).
	serverDetails *config.ServerDetails
	stdout        io.Writer
}

func NewScanCommand(params *Params) *ScanCommand {
	return &ScanCommand{params: params}
}

func (c *ScanCommand) SetRunner(r Runner) *ScanCommand               { c.runner = r; return c }
func (c *ScanCommand) SetSummaryReader(r SummaryReader) *ScanCommand { c.reader = r; return c }
func (c *ScanCommand) SetUploader(u Uploader) *ScanCommand           { c.uploader = u; return c }
func (c *ScanCommand) SetPrerequisites(p Prerequisites) *ScanCommand { c.prereqs = p; return c }
func (c *ScanCommand) SetServerDetails(s *config.ServerDetails) *ScanCommand {
	c.serverDetails = s
	return c
}
func (c *ScanCommand) SetStdout(w io.Writer) *ScanCommand { c.stdout = w; return c }

// ResolveOutputDir returns the directory the scanner writes to. When the user gave none, a CLI temp dir is created
// so the CLI always knows where summary.json is. The directory is never deleted: it holds the CBOM files.
// A user-given directory must not exist yet or be empty, and on unix must not be group or world writable: otherwise a
// stale or planted summary.json / *.cdx.json could be read as the result of this run.
func ResolveOutputDir(p *Params) (dir string, err error) {
	if p.OutputDir == "" {
		return fileutils.CreateTempDir()
	}
	info, statErr := os.Stat(p.OutputDir)
	switch {
	case statErr == nil:
		if !info.IsDir() {
			return "", errorutils.CheckErrorf("the output directory %q is not a directory", Sanitize(p.OutputDir))
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
			return "", errorutils.CheckErrorf("the output directory %q is group or world writable (mode %04o); use a private directory (chmod 700)", Sanitize(p.OutputDir), info.Mode().Perm())
		}
		entries, readErr := os.ReadDir(p.OutputDir)
		if readErr != nil {
			return "", errorutils.CheckError(readErr)
		}
		if len(entries) > 0 {
			return "", errorutils.CheckErrorf("the output directory %q is not empty: use an empty or a new directory so results of an earlier run are never uploaded", Sanitize(p.OutputDir))
		}
		return p.OutputDir, nil
	case !os.IsNotExist(statErr):
		return "", errorutils.CheckError(statErr)
	}
	if err = os.MkdirAll(p.OutputDir, 0o700); err != nil {
		return "", errorutils.CheckError(err)
	}
	return p.OutputDir, nil
}

// summaryClockSkew is the tolerance when comparing the summary modification time with the start of the run.
const summaryClockSkew = 2 * time.Second

// checkSummaryFresh fails when summary.json is older than the run, so a stale summary is never read as this run's result.
func checkSummaryFresh(outputDir string, runStart time.Time) error {
	info, err := os.Lstat(filepath.Join(outputDir, SummaryFileName))
	if err != nil {
		return nil // The reader reports a missing summary.
	}
	if info.ModTime().Before(runStart.Add(-summaryClockSkew)) {
		return fmt.Errorf("%s predates this run", SummaryFileName)
	}
	return nil
}

// Run validates the flags, checks the prerequisites, runs the scanner, uploads every ok cluster and prints one JSON summary
// on stdout. The returned error carries the exit code decision: nil iff every selected cluster was scanned and uploaded.
func (c *ScanCommand) Run(ctx context.Context) error {
	// Validation happens first, so a bad command line never reaches the network or the Analyzer Manager.
	if err := c.params.Validate(); err != nil {
		return err
	}
	if c.runner == nil || c.uploader == nil || c.prereqs == nil {
		return errorutils.CheckErrorf("'jf cluster scan' is not fully configured")
	}
	if c.reader == nil {
		c.reader = NewSummaryReader()
	}
	if c.stdout == nil {
		c.stdout = os.Stdout
	}
	// Nothing is scanned or uploaded when a prerequisite is missing.
	if err := c.prereqs.Prepare(ctx); err != nil {
		return err
	}
	outputDir, err := ResolveOutputDir(c.params)
	if err != nil {
		return err
	}
	summary, interrupted, err := c.scan(ctx, outputDir)
	if err != nil {
		// The directory may hold the scanner's partial output; tell the user where it is.
		log.Info(fmt.Sprintf("Output directory: %s", Sanitize(outputDir)))
		return err
	}
	report, failures := c.uploadAndReport(ctx, summary, outputDir, interrupted)
	if err = writeReport(c.stdout, report); err != nil {
		return errorutils.CheckError(err)
	}
	log.Info(fmt.Sprintf("Output directory: %s", Sanitize(outputDir)))
	log.Info("The files in the output directory contain cluster hostnames and addresses; handle them accordingly.")
	if len(failures) > 0 {
		return errorutils.CheckErrorf("cluster scan did not succeed: %s", strings.Join(failures, "; "))
	}
	return nil
}

// notifyContext is signal.NotifyContext; a variable so tests can observe when the signal handler is released.
var notifyContext = signal.NotifyContext

// scan runs the Analyzer Manager and reads its summary. On interrupt the finished clusters of an incomplete summary are kept.
func (c *ScanCommand) scan(ctx context.Context, outputDir string) (summary *Summary, interrupted bool, err error) {
	runStart := time.Now()
	scanCtx, stop := notifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	// Restore the default signal behaviour as soon as the first signal is seen, not only after the runner returns:
	// the runner waits for the scanner to wind down, and a second interrupt during that wait must force-quit the CLI.
	go func() {
		<-scanCtx.Done()
		stop()
	}()
	exitCode, runErr := c.runner.Run(scanCtx, RunRequest{Args: BuildAnalyzerManagerArgs(c.params, outputDir), ServerDetails: c.serverDetails})
	interrupted = scanCtx.Err() != nil
	// A second interrupt during the uploads stops the CLI (stop is idempotent).
	stop()
	if runErr != nil && !interrupted {
		return nil, false, runErr
	}
	if !interrupted {
		scannerRan, classifyErr := c.prereqs.ClassifyExitCode(exitCode)
		if classifyErr != nil {
			return nil, false, classifyErr
		}
		if !scannerRan {
			return nil, false, errorutils.CheckErrorf("the cluster scanner did not run (exit code %d)", exitCode)
		}
	} else {
		log.Warn("The scan was interrupted. Clusters that finished are uploaded.")
	}
	read := c.reader.Read
	if r, ok := c.reader.(IncompleteSummaryReader); ok && interrupted {
		read = r.ReadIncomplete
	}
	var readErr error
	if readErr = checkSummaryFresh(outputDir, runStart); readErr == nil {
		summary, readErr = read(outputDir)
	}
	if err = readErr; err != nil {
		if interrupted {
			return nil, true, errorutils.CheckErrorf("the scan was interrupted and no usable results were produced: %s", Sanitize(err.Error()))
		}
		return nil, false, errorutils.CheckErrorf("the scanner results are unusable, nothing was uploaded: %s", Sanitize(err.Error()))
	}
	return summary, interrupted, nil
}

func (c *ScanCommand) uploadAndReport(ctx context.Context, summary *Summary, outputDir string, interrupted bool) (*Report, []string) {
	report := &Report{SchemaVersion: ReportSchemaVersion, Complete: summary.Complete && !interrupted, OutputDir: Sanitize(outputDir), Clusters: []ClusterReport{}}
	var failures []string
	fail := func(name, what string) { failures = append(failures, fmt.Sprintf("%s: %s", name, what)) }
	if interrupted {
		failures = append(failures, "the scan was interrupted")
	} else if !summary.Complete {
		failures = append(failures, "the scanner summary is incomplete")
	}
	if len(summary.Clusters) == 0 {
		failures = append(failures, "no cluster was scanned")
	}
	// Uploads of finished clusters continue after an interrupt.
	uploadCtx := context.WithoutCancel(ctx)
	for _, cl := range summary.Clusters {
		name := ClusterIdentity(cl)
		entry := ClusterReport{Cluster: name, Context: cl.Context, Scan: scanReport(cl), Upload: UploadInfo{Status: UploadStatusSkipped, ReasonCode: ReasonScanNotOk}}
		switch {
		case cl.Status == StatusOK && cl.InvalidOutput == "":
			log.Info(fmt.Sprintf("Uploading the CBOM of cluster %s...", name))
			res := c.uploader.Upload(uploadCtx, cl)
			if res.Uploaded {
				entry.Upload = UploadInfo{Status: UploadStatusUploaded, ReasonCode: noReason, Repository: res.Repo, Path: res.Path, Link: res.Link}
				log.Info(fmt.Sprintf("Cluster %s uploaded: %s", name, Sanitize(res.Path)))
			} else {
				entry.Upload = UploadInfo{Status: UploadStatusFailed, ReasonCode: Sanitize(res.ReasonCode)}
				fail(name, "upload failed ("+Sanitize(res.ReasonCode)+")")
			}
		case cl.Status == StatusOK:
			log.Warn(fmt.Sprintf("Cluster %s: the CBOM file is invalid and is not uploaded: %s", name, Sanitize(cl.InvalidOutput)))
			fail(name, "invalid scanner output")
		case cl.Status == StatusUnreachable:
			if !c.params.IgnoreUnreachable {
				fail(name, "cluster unreachable")
			}
		default:
			fail(name, "scan failed")
		}
		report.Clusters = append(report.Clusters, entry)
	}
	return report, failures
}

func scanReport(cl ClusterResult) ScanReport {
	r := ScanReport{Status: cl.Status, ReasonCode: cl.ReasonCode, NotMeasured: []string{}}
	if cl.Status == StatusOK && cl.InvalidOutput != "" {
		r.Status, r.ReasonCode = StatusFailed, InvalidOutputReason
	}
	if r.ReasonCode == "" {
		r.ReasonCode = noReason
	}
	if cl.Status == StatusOK && cl.InvalidOutput == "" && len(cl.NotMeasured) > 0 {
		r.Partial, r.NotMeasured = true, cl.NotMeasured
	}
	return r
}
