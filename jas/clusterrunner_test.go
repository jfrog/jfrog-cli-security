package jas

import (
	"bytes"
	"context"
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
	"github.com/jfrog/jfrog-cli-security/commands/cluster"
	"github.com/jfrog/jfrog-client-go/utils/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const stubModePrefix = "--stub-mode="

// TestMain turns the test binary into an Analyzer Manager stub when it is started with the cluster command as first
// argument. This is cross-platform, unlike a shell script. The stub mode is given as an extra argument because the
// runner passes only a minimal environment.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == cluster.AnalyzerManagerCommand {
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
		if writeErr := os.WriteFile(param, []byte(content), 0o600); writeErr != nil {
			return 99
		}
		return 0
	case "hostile":
		// Emits terminal control sequences and bidi text on both streams; the last line has no trailing newline.
		hostile := "\x1b[31mred\x1b]52;c;QUJD\x07 \u202eevil\r\x1b[2J"
		_, _ = os.Stderr.WriteString("err:" + hostile + "\nerr-tail:partial")
		_, _ = os.Stdout.WriteString("out:" + hostile + "\nout-tail:partial")
		return 0
	case "longline":
		_, _ = os.Stdout.WriteString(strings.Repeat("a", 20000) + "\nnext\n")
		return 0
	case "progress":
		// Prints progress, then waits for the file named by param to appear, then exits 110.
		_, _ = os.Stderr.WriteString("progress-line-stderr\n")
		_, _ = os.Stdout.WriteString("progress-line-stdout\n")
		_ = os.WriteFile(param+".started", nil, 0o600)
		for i := 0; i < 500; i++ {
			if _, err := os.Stat(param); err == nil {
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

func newStubRunner(t *testing.T) (*ClusterRunner, *syncWriter) {
	exe, err := os.Executable()
	require.NoError(t, err)
	out := &syncWriter{w: &bytes.Buffer{}}
	return &ClusterRunner{AnalyzerManagerPath: exe, Output: out, InterruptGracePeriod: 2 * time.Second}, out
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

func TestClusterRunnerExitCodes(t *testing.T) {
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
		{code: 7, errContains: "unexpected exit code 7"},
	}
	for _, tc := range testCases {
		t.Run("exit "+strconv.Itoa(tc.code), func(t *testing.T) {
			runner, _ := newStubRunner(t)
			code, err := runner.Run(context.Background(), cluster.RunRequest{Args: []string{cluster.AnalyzerManagerCommand, stubModePrefix + "exit:" + strconv.Itoa(tc.code)}})
			require.NoError(t, err, "a non-zero exit code is not a runner error")
			assert.Equal(t, tc.code, code)
			ran, classifyErr := ClassifyClusterExitCode(code)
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
	ran, err := ClassifyClusterExitCode(notEntitledExitCode)
	assert.False(t, ran)
	assert.Error(t, err)
}

func TestClusterRunnerEnvArgvAndStdin(t *testing.T) {
	const canary = "CANARY-7f3a9c"
	t.Setenv("CANARY_OS_ENV", canary)
	t.Setenv("JFROG_CLI_ENCRYPTION_KEY", canary)
	t.Setenv("JF_ACCESS_TOKEN_OTHER", canary)
	t.Setenv("ARTIFACTORY_PASSWORD", canary)
	t.Setenv("KUBECONFIG", "/kube/config-allowed")
	t.Setenv("AWS_PROFILE", "aws-allowed")
	t.Setenv("HTTPS_PROXY", "http://proxy-allowed:3128")
	t.Setenv("AZURE_CLIENT_ID", "azure-allowed")

	var logBuf bytes.Buffer
	prevLogger := log.GetLogger()
	log.SetLogger(log.NewLogger(log.DEBUG, &logBuf))
	defer log.SetLogger(prevLogger)

	runner, out := newStubRunner(t)
	dumpFile := filepath.Join(t.TempDir(), "dump.txt")
	// The credentials the scanner does not need must not reach it: password is set next to a token.
	serverDetails := &config.ServerDetails{Url: "https://platform.example/", XrayUrl: "https://platform.example/xray/", AccessToken: "token-needed", Password: canary, User: "user-" + canary}
	code, err := runner.Run(context.Background(), cluster.RunRequest{
		Args:          []string{cluster.AnalyzerManagerCommand, "--output-dir=/out", stubModePrefix + "dump:" + dumpFile},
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

func TestClusterRunnerArgvLoggedAtDebugOnly(t *testing.T) {
	var logBuf bytes.Buffer
	prevLogger := log.GetLogger()
	defer log.SetLogger(prevLogger)
	runner, _ := newStubRunner(t)
	args := []string{cluster.AnalyzerManagerCommand, "--output-dir=/secret-looking-dir", stubModePrefix + "exit:0"}

	log.SetLogger(log.NewLogger(log.INFO, &logBuf))
	_, err := runner.Run(context.Background(), cluster.RunRequest{Args: args})
	require.NoError(t, err)
	assert.NotContains(t, logBuf.String(), "secret-looking-dir")

	log.SetLogger(log.NewLogger(log.DEBUG, &logBuf))
	_, err = runner.Run(context.Background(), cluster.RunRequest{Args: args})
	require.NoError(t, err)
	assert.Contains(t, logBuf.String(), "secret-looking-dir")
}

func TestClusterRunnerStreamsOutputLive(t *testing.T) {
	runner, out := newStubRunner(t)
	release := filepath.Join(t.TempDir(), "release")
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, err := runner.Run(context.Background(), cluster.RunRequest{Args: []string{cluster.AnalyzerManagerCommand, stubModePrefix + "progress:" + release}})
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

func TestClusterRunnerInterrupt(t *testing.T) {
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
		code, err := runner.Run(ctx, cluster.RunRequest{Args: []string{cluster.AnalyzerManagerCommand, stubModePrefix + "interrupt:" + marker}})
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

func TestClusterRunnerInterruptBoundedWait(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("graceful interrupt of a child process is not supported on Windows")
	}
	runner, _ := newStubRunner(t)
	runner.InterruptGracePeriod = 300 * time.Millisecond
	marker := filepath.Join(t.TempDir(), "marker")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := runner.Run(ctx, cluster.RunRequest{Args: []string{cluster.AnalyzerManagerCommand, stubModePrefix + "ignore-interrupt:" + marker}})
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

func TestClusterRunnerStartFailure(t *testing.T) {
	runner := &ClusterRunner{AnalyzerManagerPath: filepath.Join(t.TempDir(), "missing"), Output: &bytes.Buffer{}}
	_, err := runner.Run(context.Background(), cluster.RunRequest{Args: []string{cluster.AnalyzerManagerCommand}})
	assert.Error(t, err)
}

func TestCheckClusterAnalyzerManagerVersion(t *testing.T) {
	testCases := []struct {
		version string
		wantErr bool
	}{
		{version: lastUnencryptedAnalyzerManagerVersion, wantErr: true},
		{version: defaultAnalyzerManagerVersion, wantErr: defaultAnalyzerManagerVersionTooOldForCluster()},
		{version: MinClusterAnalyzerManagerVersion},
		{version: "99.0.0"},
	}
	for _, tc := range testCases {
		t.Run(tc.version, func(t *testing.T) {
			err := CheckClusterAnalyzerManagerVersion(tc.version)
			if !tc.wantErr {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), MinClusterAnalyzerManagerVersion)
		})
	}
}

func TestClusterAnalyzerManagerVersionUsesPin(t *testing.T) {
	t.Setenv(jfrogCliAnalyzerManagerVersionEnvVariable, "99.1.0")
	assert.NoError(t, CheckClusterAnalyzerManagerVersion(GetAnalyzerManagerVersion()))
	t.Setenv(jfrogCliAnalyzerManagerVersionEnvVariable, "")
}

// Compile-time check that the runner satisfies the contract of package cluster.
var _ cluster.Runner = (*ClusterRunner)(nil)

func defaultAnalyzerManagerVersionTooOldForCluster() bool {
	return !version.NewVersion(defaultAnalyzerManagerVersion).AtLeast(MinClusterAnalyzerManagerVersion)
}

func TestCheckClusterScanPrerequisites(t *testing.T) {
	yes := func() (bool, error) { return true, nil }
	no := func() (bool, error) { return false, nil }
	assert.NoError(t, checkClusterScanPrerequisites("3.155.0", yes))
	assert.NoError(t, checkClusterScanPrerequisites("3.200.1", yes))
	err := checkClusterScanPrerequisites("3.154.9", yes)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "3.155.0")
	err = checkClusterScanPrerequisites("3.155.0", no)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not entitled")
}

func TestClusterRunnerSanitizesChildOutput(t *testing.T) {
	runner, out := newStubRunner(t)
	code, err := runner.Run(context.Background(), cluster.RunRequest{Args: []string{cluster.AnalyzerManagerCommand, stubModePrefix + "hostile"}})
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

func TestClusterRunnerTruncatesLongOutputLine(t *testing.T) {
	runner, out := newStubRunner(t)
	_, err := runner.Run(context.Background(), cluster.RunRequest{Args: []string{cluster.AnalyzerManagerCommand, stubModePrefix + "longline"}})
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	require.Len(t, lines, 2)
	assert.LessOrEqual(t, len(lines[0]), maxOutputLineLength+len("..."))
	assert.True(t, strings.HasSuffix(lines[0], "..."))
	assert.Equal(t, "next", lines[1])
}
