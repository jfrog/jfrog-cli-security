package jas

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/jfrog/gofrog/version"
	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-cli-security/commands/cluster"
	clientUtils "github.com/jfrog/jfrog-client-go/utils"
	"github.com/jfrog/jfrog-client-go/utils/errorutils"
	"github.com/jfrog/jfrog-client-go/utils/log"
	"github.com/jfrog/jfrog-client-go/xray"
)

const (
	// MinClusterAnalyzerManagerVersion is the first Analyzer Manager version that contains the cluster-cbom command.
	// PLACEHOLDER until the AM release is known (AM PR 206 is a draft). defaultAnalyzerManagerVersion is bumped only at release,
	// so until then the command runs only with JFROG_CLI_ANALYZER_MANAGER_VERSION pinned to a test build.
	MinClusterAnalyzerManagerVersion = "1.68.0"
	// MinXrayVersionForClusterScan is the first Xray version that accepts the CBOM upload.
	MinXrayVersionForClusterScan = "3.155.0"
	// ClusterEntitlementFeatureId is the entitlement checked before downloading the Analyzer Manager.
	// PLACEHOLDER: the final feature name is an open question (HLD Q4); the JAS feature is used until then.
	ClusterEntitlementFeatureId = ApplicabilityFeatureId

	// Exit codes of the Analyzer Manager cluster-cbom command.
	clusterOtherFailureExitCode = 51
	clusterNoScannerExitCode    = 52
	// 110-114: the scanner ran; the outcome is in summary.json.
	clusterScannerRanMinExitCode = 110
	clusterScannerRanMaxExitCode = 114

	defaultInterruptGracePeriod = 30 * time.Second
)

// Environment variables that are passed to the scanner, besides the JFrog ones. Nothing else of the CLI environment is.
var (
	clusterEnvAllowedNames = []string{
		"HOME", "USERPROFILE", "PATH", "SYSTEMROOT", "TMPDIR", "TEMP", "TMP", "KUBECONFIG",
		"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
		"SSL_CERT_FILE", "SSL_CERT_DIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
		// Needed by kubeconfig exec/auth-provider plugins.
		"AZURE_CONFIG_DIR", "CLOUDSDK_CONFIG",
	}
	clusterEnvAllowedPrefixes = []string{"AWS_", "AZURE_", "GOOGLE_", "GCLOUD_", "CLOUDSDK_", "GKE_"}
)

// ClusterRunner runs the Analyzer Manager cluster-cbom command as a passthrough: it returns the raw exit code,
// streams the scanner output live, and passes a minimal environment. It implements cluster.Runner.
type ClusterRunner struct {
	// AnalyzerManagerPath overrides the located Analyzer Manager executable (tests).
	AnalyzerManagerPath string
	// Output receives the scanner stdout and stderr. Defaults to os.Stderr: stdout is reserved for the JSON summary.
	Output io.Writer
	// InterruptGracePeriod is how long the scanner may take to stop after an interrupt before it is killed.
	InterruptGracePeriod time.Duration
}

// NewClusterRunner returns the production runner.
func NewClusterRunner() *ClusterRunner {
	return &ClusterRunner{}
}

func (r *ClusterRunner) Run(ctx context.Context, req cluster.RunRequest) (exitCode int, err error) {
	if err = ctx.Err(); err != nil {
		return -1, err
	}
	amPath := r.AnalyzerManagerPath
	if amPath == "" {
		if amPath, err = GetAnalyzerManagerExecutable(); err != nil {
			return -1, err
		}
	}
	env, err := buildClusterEnv(req.ServerDetails)
	if err != nil {
		return -1, err
	}
	output := r.Output
	if output == nil {
		output = os.Stderr
	}
	grace := r.InterruptGracePeriod
	if grace <= 0 {
		grace = defaultInterruptGracePeriod
	}

	log.Debug(fmt.Sprintf("Launching: %s %s", amPath, strings.Join(req.Args, " ")))
	cmd := exec.Command(amPath, req.Args...)
	cmd.Env = env
	// A nil Stdin connects the child to the null device: it reads EOF at once.
	cmd.Stdin = nil
	// The scanner echoes cluster-derived text, so everything it prints is sanitised line by line before it reaches the terminal.
	sink := &sanitizedSink{out: output}
	stdoutWriter, stderrWriter := &sanitizingLineWriter{sink: sink}, &sanitizingLineWriter{sink: sink}
	defer func() {
		stdoutWriter.Flush()
		stderrWriter.Flush()
	}()
	cmd.Stdout = stdoutWriter
	cmd.Stderr = stderrWriter
	// Do not let a descendant that keeps the output pipe open block the return after the scanner exited.
	cmd.WaitDelay = grace
	setProcessGroupAttr(cmd)
	if err = cmd.Start(); err != nil {
		return -1, errorutils.CheckErrorf("failed to start the Analyzer Manager: %s", err.Error())
	}

	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()
	var waitErr error
	select {
	case waitErr = <-waitCh:
	case <-ctx.Done():
		log.Info("Interrupted, waiting for the Analyzer Manager to stop...")
		interruptProcess(cmd.Process)
		select {
		case waitErr = <-waitCh:
		case <-time.After(grace):
			log.Warn("The Analyzer Manager did not stop in time, terminating it")
			killProcessTree(cmd.Process)
			waitErr = <-waitCh
		}
	}
	var exitErr *exec.ExitError
	if waitErr != nil && !errors.As(waitErr, &exitErr) && !errors.Is(waitErr, exec.ErrWaitDelay) {
		return -1, errorutils.CheckErrorf("failed to wait for the Analyzer Manager: %s", waitErr.Error())
	}
	return cmd.ProcessState.ExitCode(), nil
}

// interruptProcess asks the scanner to stop gracefully; where that is not supported (Windows) it kills the process tree.
// maxOutputLineLength bounds one buffered output line; a longer line is cut and marked with an ellipsis.
const maxOutputLineLength = 8 * 1024

// sanitizedSink serialises the writes of the stdout and stderr line writers to the shared output.
type sanitizedSink struct {
	mu  sync.Mutex
	out io.Writer
}

func (s *sanitizedSink) writeLine(line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Output is best effort: a failing terminal must not fail the scan.
	_, _ = io.WriteString(s.out, line)
}

// sanitizingLineWriter buffers child output up to the end of a line, passes each line through cluster.SanitizeText and
// writes it with a trailing newline. Complete lines are emitted as soon as they arrive (live streaming); a partial
// line is emitted by Flush, or cut with an ellipsis when it exceeds maxOutputLineLength.
type sanitizingLineWriter struct {
	sink *sanitizedSink
	mu   sync.Mutex
	buf  []byte
	// skipping is set after an over-long line was emitted: the rest of that line is dropped.
	skipping bool
}

func (w *sanitizingLineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, b := range p {
		switch {
		case b == '\n':
			if w.skipping {
				w.skipping = false
			} else {
				w.emit("")
			}
		case w.skipping:
		default:
			w.buf = append(w.buf, b)
			if len(w.buf) >= maxOutputLineLength {
				w.emit("...")
				w.skipping = true
			}
		}
	}
	return len(p), nil
}

// Flush emits a pending partial line.
func (w *sanitizingLineWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.buf) > 0 {
		w.emit("")
	}
}

func (w *sanitizingLineWriter) emit(suffix string) {
	line := cluster.SanitizeText(string(w.buf), maxOutputLineLength) + suffix + "\n"
	w.buf = w.buf[:0]
	w.sink.writeLine(line)
}

func interruptProcess(p *os.Process) {
	if p == nil {
		return
	}
	if err := p.Signal(os.Interrupt); err != nil {
		killProcessTree(p)
	}
}

// buildClusterEnv builds the scanner environment from an allow-list. The JFrog part is the Platform URLs and the single
// credential the Analyzer Manager needs for its entitlement check (the token, or user and password when there is no token).
func buildClusterEnv(serverDetails *config.ServerDetails) (env []string, err error) {
	for _, entry := range os.Environ() {
		if key, _, _ := strings.Cut(entry, "="); isAllowedClusterEnvVar(key) {
			env = append(env, entry)
		}
	}
	if serverDetails == nil {
		return
	}
	amEnv, err := GetAnalyzerManagerEnvVariables(serverDetails)
	if err != nil {
		return nil, err
	}
	if serverDetails.AccessToken != "" {
		delete(amEnv, jfUserEnvVariable)
		delete(amEnv, jfPasswordEnvVariable)
	}
	for key, value := range amEnv {
		if value != "" {
			env = append(env, key+"="+value)
		}
	}
	return
}

func isAllowedClusterEnvVar(name string) bool {
	upper := strings.ToUpper(name)
	for _, allowed := range clusterEnvAllowedNames {
		if upper == allowed {
			return true
		}
	}
	for _, prefix := range clusterEnvAllowedPrefixes {
		if strings.HasPrefix(upper, prefix) {
			return true
		}
	}
	return false
}

// ClassifyClusterExitCode maps the Analyzer Manager exit code to the orchestrator's decision. scannerRan is true when
// the scanner ran and summary.json must be read (0 and 110-114). Every other code is a hard error; exit 31 is never success.
func ClassifyClusterExitCode(exitCode int) (scannerRan bool, err error) {
	switch {
	case exitCode == 0 || (exitCode >= clusterScannerRanMinExitCode && exitCode <= clusterScannerRanMaxExitCode):
		return true, nil
	case exitCode == notEntitledExitCode:
		return false, errorutils.CheckErrorf("the JFrog Platform is not entitled to scan clusters (Analyzer Manager exit code %d). Check the subscription and the Xray configuration", exitCode)
	case exitCode == unsupportedCommandExitCode:
		return false, errorutils.CheckErrorf("this Analyzer Manager version does not support the %s command (exit code %d); version %s or later is required", cluster.AnalyzerManagerCommand, exitCode, MinClusterAnalyzerManagerVersion)
	case exitCode == unsupportedOsExitCode:
		return false, errorutils.CheckErrorf("the cluster scan is not supported on this operating system (Analyzer Manager exit code %d)", exitCode)
	case exitCode == clusterOtherFailureExitCode:
		return false, errorutils.CheckErrorf("the Analyzer Manager failed to run the cluster scan (exit code %d). Run with JFROG_CLI_LOG_LEVEL=DEBUG for details", exitCode)
	case exitCode == clusterNoScannerExitCode:
		return false, errorutils.CheckErrorf("there is no cluster scanner for this platform (Analyzer Manager exit code %d)", exitCode)
	}
	return false, errorutils.CheckErrorf("the Analyzer Manager exited with unexpected exit code %d", exitCode)
}

// CheckClusterAnalyzerManagerVersion refuses an Analyzer Manager version that has no cluster-cbom command.
func CheckClusterAnalyzerManagerVersion(amVersion string) error {
	if version.NewVersion(amVersion).AtLeast(MinClusterAnalyzerManagerVersion) {
		return nil
	}
	return errorutils.CheckErrorf("'jf cluster scan' requires Analyzer Manager version %s or later, but version %s is selected. Set %s to a version that has the %s command",
		MinClusterAnalyzerManagerVersion, amVersion, jfrogCliAnalyzerManagerVersionEnvVariable, cluster.AnalyzerManagerCommand)
}

// DownloadClusterAnalyzerManager downloads the Analyzer Manager for the cluster scan. Unlike DownloadAnalyzerManagerIfNeeded it
// never falls back to the last unencrypted version (1.60.0), which has no cluster-cbom command: a failure is returned.
func DownloadClusterAnalyzerManager(remoteRepo string, serverDetails *config.ServerDetails) (amVersion string, err error) {
	amVersion = GetAnalyzerManagerVersion()
	if err = CheckClusterAnalyzerManagerVersion(amVersion); err != nil {
		return "", err
	}
	analyzerManagerDir, err := GetAnalyzerManagerDirAbsolutePath()
	if err != nil {
		return "", err
	}
	if err = downloadEncryptedAnalyzerManagerIfNeeded(amVersion, analyzerManagerDir, remoteRepo, serverDetails, "", 0); err != nil {
		return "", errorutils.CheckErrorf("failed to download Analyzer Manager %s: %s. Check the JAS entitlement and the connection to Xray", amVersion, err.Error())
	}
	return amVersion, nil
}

// CheckClusterScanPrerequisites checks, before the Analyzer Manager is downloaded, that Xray is at least
// MinXrayVersionForClusterScan and that the Platform is entitled. T4 calls it with an Xray services manager.
func CheckClusterScanPrerequisites(xrayManager *xray.XrayServicesManager) error {
	xrayVersion, err := xrayManager.GetVersion()
	if err != nil {
		return err
	}
	return checkClusterScanPrerequisites(xrayVersion, func() (bool, error) {
		return IsEntitledForJas(xrayManager, xrayVersion)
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
		return errorutils.CheckErrorf("the JFrog Platform is not entitled to scan clusters (feature %s)", ClusterEntitlementFeatureId)
	}
	return nil
}
