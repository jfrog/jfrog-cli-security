package jas

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jfrog/gofrog/version"
	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-cli-security/utils"
	"github.com/jfrog/jfrog-client-go/utils/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	stubModePrefix = "--stub-mode="
	// amCommand is the Analyzer Manager command the test binary answers to as the stub.
	amCommand = "cluster-cbom"
)

// TestMain turns the test binary into an Analyzer Manager stub when it is started with the cluster command as first
// argument. This is cross-platform, unlike a shell script. The stub mode is given as an extra argument because the
// runner passes only a minimal environment.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == amCommand {
		os.Exit(runAnalyzerManagerStub(os.Args[2:]))
	}
	os.Exit(m.Run())
}

func stubArg(args []string) (mode string) {
	for _, arg := range args {
		if strings.HasPrefix(arg, stubModePrefix) {
			return strings.TrimPrefix(arg, stubModePrefix)
		}
	}
	return
}

func runAnalyzerManagerStub(args []string) int {
	mode, param, _ := strings.Cut(stubArg(args), ":")
	switch mode {
	case "exit":
		code, _ := strconv.Atoi(param)
		return code
	case "dump":
		// Writes the environment and the stdin state to the file named by param.
		stdinBuf := make([]byte, 1)
		n, err := os.Stdin.Read(stdinBuf)
		content := strings.Join(os.Environ(), "\n") + "\n--stdin--\n" + strconv.Itoa(n) + ":" + strconv.FormatBool(err != nil) + "\n--args--\n" + strings.Join(args, "\n")
		if writeErr := os.WriteFile(param, []byte(content), 0o600); writeErr != nil { // #nosec G703 -- test helper, temp paths only
			return 99
		}
		return 0
	case "hostile":
		// Emits terminal control sequences and bidi text on both streams; the last line has no trailing newline.
		hostile := "\x1b[31mred\x1b]52;c;QUJD\x07 \u202eevil\r\x1b[2J"
		_, _ = os.Stderr.WriteString("err:" + hostile + "\nerr-tail:partial")
		_, _ = os.Stdout.WriteString("out:" + hostile + "\nout-tail:partial")
		return 0
	case "routing":
		_, _ = os.Stderr.WriteString("[3/12] prod-eu: scanning\n")
		_, _ = os.Stdout.WriteString("report-line\n")
		return 0
	case "blank":
		_, _ = os.Stderr.WriteString("scanner-line-1\n\n   \nscanner-line-2\n\n")
		return 0
	case "longline":
		_, _ = os.Stdout.WriteString(strings.Repeat("a", 20000) + "\nnext\n")
		return 0
	case "progress":
		// Prints progress, then waits for the file named by param to appear, then exits 110.
		_, _ = os.Stderr.WriteString("progress-line-stderr\n")
		_, _ = os.Stdout.WriteString("progress-line-stdout\n")
		_ = os.WriteFile(param+".started", nil, 0o600) // #nosec G703 -- test helper, temp paths only
		for i := 0; i < 500; i++ {
			if _, err := os.Stat(param); err == nil { // #nosec G703 -- test helper, temp paths only
				return 110
			}
			time.Sleep(10 * time.Millisecond)
		}
		return 98
	case "interrupt":
		// Waits for an interrupt and exits 112 (graceful stop). Mode "ignore-interrupt" never exits by itself.
		waitForInterrupt(param)
		return 112
	case "ignore-interrupt":
		ignoreInterruptAndSleep(param)
		return 0
	}
	return 97
}

func newStubRunner(t *testing.T) (*AnalyzerManagerRunner, *syncWriter) {
	exe, err := os.Executable()
	require.NoError(t, err)
	out := &syncWriter{w: &bytes.Buffer{}}
	return &AnalyzerManagerRunner{AnalyzerManagerPath: exe, Output: out, InterruptGracePeriod: 2 * time.Second}, out
}

type syncWriter struct {
	mu sync.Mutex
	w  *bytes.Buffer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

func (s *syncWriter) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.String()
}

func TestRunnerExitCodes(t *testing.T) {
	testCases := []struct {
		code        int
		scannerRan  bool
		errContains string
	}{
		{code: 0, scannerRan: true},
		{code: 110, scannerRan: true},
		{code: 111, scannerRan: true},
		{code: 112, scannerRan: true},
		{code: 113, scannerRan: true},
		{code: 114, scannerRan: true},
		{code: 31, errContains: "not entitled"},
		{code: 13, errContains: "does not support"},
		{code: 55, errContains: "operating system"},
		{code: 51, errContains: "failed"},
		{code: 52, errContains: "platform"},
		{code: 54, errContains: "handshake"},
		{code: 7, errContains: "unexpected exit code 7"},
	}
	for _, tc := range testCases {
		t.Run("exit "+strconv.Itoa(tc.code), func(t *testing.T) {
			runner, _ := newStubRunner(t)
			code, err := runner.Run(context.Background(), AnalyzerManagerRunRequest{Args: []string{amCommand, stubModePrefix + "exit:" + strconv.Itoa(tc.code)}})
			require.NoError(t, err, "a non-zero exit code is not a runner error")
			assert.Equal(t, tc.code, code)
			ran, classifyErr := ClassifyCbomExitCode(code, "cluster scan")
			assert.Equal(t, tc.scannerRan, ran)
			if tc.errContains == "" {
				assert.NoError(t, classifyErr)
			} else {
				require.Error(t, classifyErr)
				assert.Contains(t, classifyErr.Error(), tc.errContains)
			}
		})
	}
}

func TestClassifyNotEntitledIsNeverSuccess(t *testing.T) {
	ran, err := ClassifyCbomExitCode(NotEntitledExitCode, "cluster scan")
	assert.False(t, ran)
	assert.Error(t, err)
}

func TestRunnerEnvArgvAndStdin(t *testing.T) {
	const canary = "CANARY-7f3a9c"
	t.Setenv("CANARY_OS_ENV", canary)
	t.Setenv("JFROG_CLI_ENCRYPTION_KEY", canary)
	t.Setenv("JF_ACCESS_TOKEN_OTHER", canary)
	t.Setenv("ARTIFACTORY_PASSWORD", canary)
	t.Setenv("KUBECONFIG", "/kube/config-allowed")
	t.Setenv("AWS_PROFILE", "aws-allowed")
	t.Setenv("HTTPS_PROXY", "http://proxy-allowed:3128")
	t.Setenv("AZURE_CLIENT_ID", "azure-allowed")
	t.Setenv("JFROG_CLI_LOG_LEVEL", canary)
	t.Setenv("AM_LOG_LEVEL", canary)
	t.Setenv("JF_TOKEN", canary)
	for _, name := range []string{"USER", "LOGNAME", "LANG", "TZ", "PATHEXT", "GOOGLE_APPLICATION_CREDENTIALS", "USE_GKE_GCLOUD_AUTH_PLUGIN", "LC_ALL", "OCI_CLI_PROFILE", "XDG_RUNTIME_DIR", "http_proxy", "no_proxy", "APPDATA", "LOCALAPPDATA", "SYSTEMDRIVE", "COMSPEC", "HOMEDRIVE", "HOMEPATH", "USERNAME", "CLOUDSDK_CORE_PROJECT"} {
		t.Setenv(name, "allowed-"+name)
	}

	var logBuf bytes.Buffer
	prevLogger := log.GetLogger()
	log.SetLogger(log.NewLogger(log.DEBUG, &logBuf))
	defer log.SetLogger(prevLogger)

	runner, out := newStubRunner(t)
	dumpFile := filepath.Join(t.TempDir(), "dump.txt")
	// The credentials the scanner does not need must not reach it: password is set next to a token.
	serverDetails := &config.ServerDetails{Url: "https://platform.example/", XrayUrl: "https://platform.example/xray/", AccessToken: "token-needed", Password: canary, User: "user-" + canary}
	code, err := runner.Run(context.Background(), AnalyzerManagerRunRequest{
		Args:          []string{amCommand, "--output-dir=/out", stubModePrefix + "dump:" + dumpFile},
		ServerDetails: serverDetails,
	})
	require.NoError(t, err)
	require.Equal(t, 0, code)

	content, err := os.ReadFile(dumpFile)
	require.NoError(t, err)
	dump := string(content)
	envPart, rest, _ := strings.Cut(dump, "\n--stdin--\n")
	stdinPart, argsPart, _ := strings.Cut(rest, "\n--args--\n")

	// Allow-listed vars pass, JFrog URLs and the single credential pass.
	assert.Contains(t, envPart, "KUBECONFIG=/kube/config-allowed")
	assert.Contains(t, envPart, "AWS_PROFILE=aws-allowed")
	assert.Contains(t, envPart, "HTTPS_PROXY=http://proxy-allowed:3128")
	assert.Contains(t, envPart, "AZURE_CLIENT_ID=azure-allowed")
	for _, name := range []string{"USER", "LOGNAME", "LANG", "TZ", "PATHEXT", "GOOGLE_APPLICATION_CREDENTIALS", "USE_GKE_GCLOUD_AUTH_PLUGIN", "LC_ALL", "OCI_CLI_PROFILE", "XDG_RUNTIME_DIR", "http_proxy", "no_proxy", "APPDATA", "LOCALAPPDATA", "SYSTEMDRIVE", "COMSPEC", "HOMEDRIVE", "HOMEPATH", "USERNAME", "CLOUDSDK_CORE_PROJECT"} {
		assert.Contains(t, "\n"+envPart+"\n", "\n"+name+"=allowed-"+name+"\n")
	}
	assert.Contains(t, envPart, "JF_TOKEN=token-needed")
	assert.Contains(t, envPart, "JF_PLATFORM_URL=https://platform.example/")
	assert.Contains(t, envPart, "JF_PLATFORM_XRAY_URL=https://platform.example/xray/")
	// No os.Environ passthrough and no extra credentials.
	assert.NotContains(t, envPart, canary)
	assert.NotContains(t, envPart, "JF_PASS=")
	assert.NotContains(t, envPart, "JF_USER=")
	assert.NotContains(t, envPart, "CANARY_OS_ENV")
	for _, line := range strings.Split(envPart, "\n") {
		key, _, _ := strings.Cut(line, "=")
		assert.False(t, strings.HasPrefix(strings.ToUpper(key), "JFROG_"), "unexpected JFROG_ variable %s", key)
	}
	// Stdin is closed: the read returns no data and an error (EOF).
	assert.Equal(t, "0:true", strings.TrimSpace(stdinPart))
	// Argv reaches the scanner but is logged at Debug only and carries no secret.
	assert.Contains(t, argsPart, "--output-dir=/out")
	assert.NotContains(t, logBuf.String(), "token-needed")
	assert.NotContains(t, logBuf.String(), canary)
	assert.NotContains(t, out.String(), canary)
}

func TestRunnerArgvLoggedAtDebugOnly(t *testing.T) {
	var logBuf bytes.Buffer
	prevLogger := log.GetLogger()
	defer log.SetLogger(prevLogger)
	runner, _ := newStubRunner(t)
	args := []string{amCommand, "--output-dir=/secret-looking-dir", stubModePrefix + "exit:0"}

	log.SetLogger(log.NewLogger(log.INFO, &logBuf))
	_, err := runner.Run(context.Background(), AnalyzerManagerRunRequest{Args: args})
	require.NoError(t, err)
	assert.NotContains(t, logBuf.String(), "secret-looking-dir")

	log.SetLogger(log.NewLogger(log.DEBUG, &logBuf))
	_, err = runner.Run(context.Background(), AnalyzerManagerRunRequest{Args: args})
	require.NoError(t, err)
	assert.Contains(t, logBuf.String(), "secret-looking-dir")
}

func TestRunnerStreamsOutputLive(t *testing.T) {
	runner, out := newStubRunner(t)
	release := filepath.Join(t.TempDir(), "release")
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, err := runner.Run(context.Background(), AnalyzerManagerRunRequest{Args: []string{amCommand, stubModePrefix + "progress:" + release}})
		done <- result{code, err}
	}()
	// The scanner is still running (waiting for the release file) while its output is already visible.
	require.Eventually(t, func() bool {
		return strings.Contains(out.String(), "progress-line-stderr") && strings.Contains(out.String(), "progress-line-stdout")
	}, 10*time.Second, 20*time.Millisecond)
	select {
	case <-done:
		t.Fatal("runner returned before the scanner exited")
	default:
	}
	require.NoError(t, os.WriteFile(release, nil, 0o600))
	res := <-done
	require.NoError(t, res.err)
	assert.Equal(t, 110, res.code)
}

func TestRunnerInterrupt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("graceful interrupt of a child process is not supported on Windows")
	}
	runner, _ := newStubRunner(t)
	marker := filepath.Join(t.TempDir(), "marker")
	ctx, cancel := context.WithCancel(context.Background())
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, err := runner.Run(ctx, AnalyzerManagerRunRequest{Args: []string{amCommand, stubModePrefix + "interrupt:" + marker}})
		done <- result{code, err}
	}()
	require.Eventually(t, func() bool { _, err := os.Stat(marker + ".started"); return err == nil }, 10*time.Second, 20*time.Millisecond)
	cancel()
	select {
	case res := <-done:
		require.NoError(t, res.err)
		assert.Equal(t, 112, res.code, "the scanner's own exit code is returned after the interrupt")
	case <-time.After(10 * time.Second):
		t.Fatal("runner did not return after the context was cancelled")
	}
}

func TestRunnerInterruptBoundedWait(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("graceful interrupt of a child process is not supported on Windows")
	}
	runner, _ := newStubRunner(t)
	runner.InterruptGracePeriod = 300 * time.Millisecond
	marker := filepath.Join(t.TempDir(), "marker")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := runner.Run(ctx, AnalyzerManagerRunRequest{Args: []string{amCommand, stubModePrefix + "ignore-interrupt:" + marker}})
		done <- err
	}()
	require.Eventually(t, func() bool { _, err := os.Stat(marker + ".started"); return err == nil }, 10*time.Second, 20*time.Millisecond)
	cancel()
	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("a scanner ignoring the interrupt must be killed after the grace period")
	}
}

func TestRunnerStartFailure(t *testing.T) {
	runner := &AnalyzerManagerRunner{AnalyzerManagerPath: filepath.Join(t.TempDir(), "missing"), Output: &bytes.Buffer{}}
	_, err := runner.Run(context.Background(), AnalyzerManagerRunRequest{Args: []string{amCommand}})
	assert.Error(t, err)
}

func TestCheckCbomAnalyzerManagerVersion(t *testing.T) {
	// An empty pin means "not pinned": the default version is selected.
	t.Setenv(JfrogCliAnalyzerManagerVersionEnvVariable, "")
	defaultVersion := GetAnalyzerManagerVersion()
	testCases := []struct {
		version string
		wantErr bool
	}{
		{version: "1.60.0", wantErr: true},
		{version: defaultVersion, wantErr: !version.NewVersion(defaultVersion).AtLeast(MinCbomAnalyzerManagerVersion)},
		{version: MinCbomAnalyzerManagerVersion},
		{version: "99.0.0"},
	}
	for _, tc := range testCases {
		t.Run(tc.version, func(t *testing.T) {
			err := CheckCbomAnalyzerManagerVersion(tc.version)
			if !tc.wantErr {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), MinCbomAnalyzerManagerVersion)
		})
	}
}

func TestAnalyzerManagerVersionUsesPin(t *testing.T) {
	t.Setenv(JfrogCliAnalyzerManagerVersionEnvVariable, "99.1.0")
	assert.NoError(t, CheckCbomAnalyzerManagerVersion(GetAnalyzerManagerVersion()))
	t.Setenv(JfrogCliAnalyzerManagerVersionEnvVariable, "")
}

func TestRunnerSanitizesChildOutput(t *testing.T) {
	runner, out := newStubRunner(t)
	code, err := runner.Run(context.Background(), AnalyzerManagerRunRequest{Args: []string{amCommand, stubModePrefix + "hostile"}})
	require.NoError(t, err)
	assert.Equal(t, 0, code)
	got := out.String()
	for _, bad := range []string{"\x1b", "\x07", "\r", "\u202e", "\u202d", "\u2066", "\u2069"} {
		assert.NotContains(t, got, bad)
	}
	assert.Contains(t, got, "red")
	assert.Contains(t, got, "evil")
	// The partial last line of each stream is flushed when the process exits.
	assert.Contains(t, got, "err-tail:partial")
	assert.Contains(t, got, "out-tail:partial")
	assert.Contains(t, got, "\n", "lines stay separated")
}

func TestRunnerTruncatesLongOutputLine(t *testing.T) {
	runner, out := newStubRunner(t)
	_, err := runner.Run(context.Background(), AnalyzerManagerRunRequest{Args: []string{amCommand, stubModePrefix + "longline"}})
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	require.Len(t, lines, 2)
	assert.LessOrEqual(t, len(lines[0]), utils.MaxOutputLineLength+len("..."))
	assert.True(t, strings.HasSuffix(lines[0], "..."))
	assert.Equal(t, "next", lines[1])
}

// captureLogger replaces the CLI logger with one that writes to a buffer, at the given level.
func captureLogger(t *testing.T, level log.LevelType) *syncWriter {
	out := &syncWriter{w: &bytes.Buffer{}}
	prev := log.GetLogger()
	log.SetLogger(log.NewLogger(level, out))
	t.Cleanup(func() { log.SetLogger(prev) })
	return out
}

func TestRunnerWithoutOutputLogsSanitisedLinesThroughTheLogger(t *testing.T) {
	logs := captureLogger(t, log.DEBUG)
	runner, _ := newStubRunner(t)
	runner.Output = nil
	code, err := runner.Run(context.Background(), AnalyzerManagerRunRequest{Args: []string{amCommand, stubModePrefix + "hostile"}})
	require.NoError(t, err)
	assert.Equal(t, 0, code)
	got := logs.String()
	for _, bad := range []string{"\x1b", "\x07", "\r", "\u202e"} {
		assert.NotContains(t, got, bad)
	}
	var scannerLines []string
	for _, l := range strings.Split(strings.TrimRight(got, "\n"), "\n") {
		if strings.Contains(l, "red") || strings.Contains(l, "tail:partial") {
			scannerLines = append(scannerLines, l)
		}
	}
	require.NotEmpty(t, scannerLines, "scanner lines are logged: %q", got)
	for _, l := range scannerLines {
		assert.Contains(t, l, "[Debug]", "scanner output is Debug and carries the CLI logger prefix")
	}
	assert.Contains(t, got, "err-tail:partial")
	assert.Contains(t, got, "out-tail:partial")
}

func TestRunnerRoutesScannerOutputToDebugOnly(t *testing.T) {
	runner, _ := newStubRunner(t)
	runner.Output = nil
	logs := captureLogger(t, log.INFO)
	_, err := runner.Run(context.Background(), AnalyzerManagerRunRequest{Args: []string{amCommand, stubModePrefix + "routing"}})
	require.NoError(t, err)
	assert.NotContains(t, logs.String(), "[3/12]", "scanner progress is hidden at Info")
	assert.NotContains(t, logs.String(), "report-line")

	logs = captureLogger(t, log.DEBUG)
	_, err = runner.Run(context.Background(), AnalyzerManagerRunRequest{Args: []string{amCommand, stubModePrefix + "routing"}})
	require.NoError(t, err)
	assert.Contains(t, logs.String(), "[Debug] report-line")
	assert.Contains(t, logs.String(), "[Debug] [3/12] prod-eu: scanning")
	assert.NotContains(t, logs.String(), "[Info]")
}

func TestRunnerLoggerDropsEmptyLinesAndRespectsLogLevel(t *testing.T) {
	logs := captureLogger(t, log.ERROR)
	runner, _ := newStubRunner(t)
	runner.Output = nil
	_, err := runner.Run(context.Background(), AnalyzerManagerRunRequest{Args: []string{amCommand, stubModePrefix + "blank"}})
	require.NoError(t, err)
	assert.NotContains(t, logs.String(), "scanner-line", "scanner lines are hidden at the ERROR level")

	logs = captureLogger(t, log.DEBUG)
	_, err = runner.Run(context.Background(), AnalyzerManagerRunRequest{Args: []string{amCommand, stubModePrefix + "blank"}})
	require.NoError(t, err)
	var lines []string
	for _, l := range strings.Split(strings.TrimRight(logs.String(), "\n"), "\n") {
		if !strings.Contains(l, "Launching:") {
			lines = append(lines, l)
		}
	}
	require.Len(t, lines, 2, "the blank lines are dropped: %q", logs.String())
	assert.Contains(t, lines[0], "scanner-line-1")
	assert.Contains(t, lines[1], "scanner-line-2")
}

func TestRunnerDefaultOutputDoesNotWriteToStdout(t *testing.T) {
	captureLogger(t, log.INFO)
	origStdout := os.Stdout
	r, w, err := os.Pipe()
	require.NoError(t, err)
	os.Stdout = w
	runner, _ := newStubRunner(t)
	runner.Output = nil
	_, runErr := runner.Run(context.Background(), AnalyzerManagerRunRequest{Args: []string{amCommand, stubModePrefix + "hostile"}})
	os.Stdout = origStdout
	require.NoError(t, w.Close())
	data, readErr := io.ReadAll(r)
	require.NoError(t, readErr)
	require.NoError(t, runErr)
	assert.Empty(t, string(data))
}
