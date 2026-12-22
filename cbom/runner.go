// Package cbom runs the JFrog Analyzer Manager CBOM scanners as a passthrough: it prepares the Analyzer Manager,
// launches it with a minimal environment, streams its sanitised output and classifies its exit code. It knows nothing
// about the command that uses it (cluster scan today). It is specific to Analyzer Manager scanners: a CBOM that comes from
// another producer (the Xray indexer for image scans) does not use it. The CBOM vocabulary shared by commands lives in
// package utils/formats/cbomutils. Package cbom imports packages jas and utils; neither imports it.
package cbom

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-cli-security/jas"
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

// RunRequest is what a Runner needs to start the scanner.
type RunRequest struct {
	// Args is the Analyzer Manager argument list after the binary name, starting with the Analyzer Manager command.
	// It may contain paths; log it at Debug level only.
	Args []string
	// ServerDetails are the Platform credentials Analyzer Manager needs (entitlement check). May be nil in tests.
	ServerDetails *config.ServerDetails
}

// Runner runs an Analyzer Manager CBOM command and returns its raw exit code.
// The error is non-nil only when the process could not be started or waited for; a non-zero exit code is not an error.
// Stdout and stderr of the scanner must go to the CLI logger (stderr), stdin must be closed.
// On ctx cancellation the runner waits (bounded) for the process, then returns its exit code.
type Runner interface {
	Run(ctx context.Context, req RunRequest) (exitCode int, err error)
}

// AnalyzerManagerRunner runs an Analyzer Manager command as a passthrough: it returns the raw exit code,
// streams the scanner output live, and passes a minimal environment. It implements Runner.
type AnalyzerManagerRunner struct {
	// AnalyzerManagerPath overrides the located Analyzer Manager executable (tests).
	AnalyzerManagerPath string
	// Output receives the sanitised scanner stdout and stderr lines. When nil, each line goes through the CLI logger
	// (stderr; the scanner progress on its stderr at Info level, its own stdout report at Debug level): stdout is reserved for the summary.
	Output io.Writer
	// InterruptGracePeriod is how long the scanner may take to stop after an interrupt before it is killed.
	InterruptGracePeriod time.Duration
}

// NewRunner returns the production runner.
func NewRunner() *AnalyzerManagerRunner {
	return &AnalyzerManagerRunner{}
}

func (r *AnalyzerManagerRunner) Run(ctx context.Context, req RunRequest) (exitCode int, err error) {
	if err = ctx.Err(); err != nil {
		return -1, err
	}
	amPath := r.AnalyzerManagerPath
	if amPath == "" {
		if amPath, err = jas.GetAnalyzerManagerExecutable(); err != nil {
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
	// The scanner echoes cluster-derived text, so everything it prints is sanitised line by line before it reaches the terminal.
	sink := &sanitizedSink{out: r.Output}
	stdoutWriter, stderrWriter := &sanitizingLineWriter{sink: sink}, &sanitizingLineWriter{sink: sink, progress: true}
	defer func() {
		stdoutWriter.Flush()
		stderrWriter.Flush()
	}()
	cmd.Stdout = stdoutWriter
	cmd.Stderr = stderrWriter
	// Do not let a descendant that keeps the output pipe open block the return after the scanner exited.
	cmd.WaitDelay = grace
	jas.SetProcessGroupAttr(cmd)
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
			jas.KillProcessTree(cmd.Process)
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
func interruptProcess(p *os.Process) {
	if p == nil {
		return
	}
	if err := p.Signal(os.Interrupt); err != nil {
		jas.KillProcessTree(p)
	}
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
	amEnv, err := jas.GetAnalyzerManagerEnvVariables(serverDetails)
	if err != nil {
		return nil, err
	}
	if serverDetails.AccessToken != "" {
		delete(amEnv, jas.JfUserEnvVariable)
		delete(amEnv, jas.JfPasswordEnvVariable)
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
