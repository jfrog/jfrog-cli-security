// Runner for Analyzer Manager commands that report through their exit code and an output directory (for example the cluster scan),
// as opposed to the JAS scanners that read a config file and write a SARIF file (see AnalyzerManager.Exec).
// It differs from those in what a long-running scan that reads untrusted data needs: a context with a graceful interrupt
// (so a scanner can write the results of what finished), the raw exit code, live output instead of a buffered
// combined one, and an allow-listed environment instead of the whole CLI environment.

package jas

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-client-go/utils/errorutils"
	"github.com/jfrog/jfrog-client-go/utils/log"
)

const defaultInterruptGracePeriod = 30 * time.Second

// Environment variables that are passed to the scanner, besides the JFrog ones. Nothing else of the CLI environment is.
// The list follows the scanner's own retain list, so kubeconfig exec/auth-provider plugins (aws, gcloud, az, oci) keep working.
// The Analyzer Manager scrubs the JF_, JFROG_, AM_ and ARTIFACTORY_ prefixes from the scanner environment.
var (
	envAllowedNames = []string{
		"HOME", "USER", "USERNAME", "LOGNAME", "PATH", "PATHEXT", "KUBECONFIG", "LANG", "TZ", "TMPDIR", "TEMP", "TMP",
		"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR",
		"GOOGLE_APPLICATION_CREDENTIALS", "CLOUDSDK_CONFIG", "USE_GKE_GCLOUD_AUTH_PLUGIN",
		"APPDATA", "LOCALAPPDATA", "USERPROFILE", "SYSTEMROOT", "SYSTEMDRIVE", "COMSPEC", "HOMEDRIVE", "HOMEPATH",
	}
	envAllowedPrefixes = []string{"AWS_", "AZURE_", "CLOUDSDK_", "GOOGLE_", "LC_", "OCI_", "XDG_", "GCLOUD_", "GKE_"}
)

// AnalyzerManagerRunRequest is what AnalyzerManagerRunner needs to start the scanner.
type AnalyzerManagerRunRequest struct {
	// Args is the Analyzer Manager argument list after the binary name, starting with the Analyzer Manager command.
	// It may contain paths; log it at Debug level only.
	Args []string
	// ScanName names the scan in the error messages for the exit codes the Analyzer Manager reports itself (for example "cluster scan").
	ScanName string
	// ServerDetails are the Platform credentials Analyzer Manager needs (entitlement check). May be nil in tests.
	ServerDetails *config.ServerDetails
}

// AnalyzerManagerRunner runs an Analyzer Manager command as a passthrough: it returns the raw exit code (the error is non-nil
// when the process could not be started or waited for, or when the exit code is one the Analyzer Manager reports itself:
// not entitled, unsupported command or system, other failure, no scanner, no handshake key; any other code is the scanner's), streams the scanner output live, and passes a minimal environment.
// The scanner stdin is closed. On ctx cancellation it interrupts the process, waits for it (bounded), then returns its exit code.
type AnalyzerManagerRunner struct {
	// AnalyzerManagerPath overrides the located Analyzer Manager executable (tests).
	AnalyzerManagerPath string
	// Output receives the scanner stdout and stderr lines. When nil, each line goes through the CLI logger at Debug level
	// (stderr): the stdout of the CLI is reserved for the command's own result.
	Output io.Writer
	// InterruptGracePeriod is how long the scanner may take to stop after an interrupt before it is killed.
	InterruptGracePeriod time.Duration
}

// NewAnalyzerManagerRunner returns the production runner.
func NewAnalyzerManagerRunner() *AnalyzerManagerRunner {
	return &AnalyzerManagerRunner{}
}

func (r *AnalyzerManagerRunner) Run(ctx context.Context, req AnalyzerManagerRunRequest) (exitCode int, err error) {
	if err = ctx.Err(); err != nil {
		return -1, err
	}
	amPath := r.AnalyzerManagerPath
	if amPath == "" {
		if amPath, err = GetAnalyzerManagerExecutable(); err != nil {
			return -1, err
		}
	}
	env, err := buildEnv(req.ServerDetails)
	if err != nil {
		return -1, err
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
	// One writer for both streams: exec then copies them with a single goroutine, so the lines never interleave mid-line.
	output := &lineWriter{out: r.Output}
	defer output.flush()
	cmd.Stdout = output
	cmd.Stderr = output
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
	exitCode = cmd.ProcessState.ExitCode()
	// The exit code is returned with the error, so a caller that stopped the run itself (an interrupt) can still read it.
	return exitCode, analyzerManagerExitCodeError(exitCode, req.ScanName)
}

// interruptProcess asks the scanner to stop gracefully; where that is not supported (Windows) it kills the process tree.
func interruptProcess(p *os.Process) {
	if p == nil {
		return
	}
	if err := p.Signal(os.Interrupt); err != nil {
		killProcessTree(p)
	}
}

// lineWriter forwards the scanner output line by line: to out when set, otherwise to the CLI logger at Debug level
// (stderr only, empty lines dropped), as the stdout of the CLI is reserved for the command's own result.
type lineWriter struct {
	out io.Writer
	buf []byte
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			return len(p), nil
		}
		w.emit(string(w.buf[:i]))
		w.buf = w.buf[i+1:]
	}
}

// flush emits a pending partial line.
func (w *lineWriter) flush() {
	if len(w.buf) > 0 {
		w.emit(string(w.buf))
		w.buf = nil
	}
}

func (w *lineWriter) emit(line string) {
	line = strings.TrimRight(line, "\r")
	if w.out == nil {
		if strings.TrimSpace(line) != "" {
			log.Debug(line)
		}
		return
	}
	// Output is best effort: a failing terminal must not fail the scan.
	_, _ = io.WriteString(w.out, line+"\n")
}

// buildEnv builds the scanner environment from an allow-list. The JFrog part is the Platform URLs and the single
// credential the Analyzer Manager needs for its entitlement check (the token, or user and password when there is no token).
func buildEnv(serverDetails *config.ServerDetails) (env []string, err error) {
	for _, entry := range os.Environ() {
		if key, _, _ := strings.Cut(entry, "="); isAllowedEnvVar(key) {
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

func isAllowedEnvVar(name string) bool {
	upper := strings.ToUpper(name)
	for _, allowed := range envAllowedNames {
		if upper == allowed {
			return true
		}
	}
	for _, prefix := range envAllowedPrefixes {
		if strings.HasPrefix(upper, prefix) {
			return true
		}
	}
	return false
}
