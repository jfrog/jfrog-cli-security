package jas

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/jfrog/gofrog/version"
	"github.com/jfrog/jfrog-cli-security/utils"
	"github.com/jfrog/jfrog-cli-security/utils/jasutils"
	"github.com/jfrog/jfrog-cli-security/utils/results"

	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-cli-core/v2/utils/coreutils"
	"github.com/jfrog/jfrog-client-go/utils/errorutils"
	"github.com/jfrog/jfrog-client-go/utils/io/fileutils"
	"github.com/jfrog/jfrog-client-go/utils/log"
)

const (
	ApplicabilityFeatureId                    = "contextual_analysis"
	TransitiveContextualAnalysisFeatureId     = "transitive_contextual_analysis"
	AnalyzerManagerZipName                    = "analyzerManager.zip"
	defaultAnalyzerManagerVersion             = "1.69.0"
	firstEncryptedAnalyzerManagerVersion      = "1.61.0"
	lastUnencryptedAnalyzerManagerVersion     = "1.60.0"
	analyzerManagerDownloadPath               = "xsc-gen-exe-analyzer-manager-local/v1"
	analyzerManagerDirName                    = "analyzerManager"
	analyzerManagerExecutableName             = "analyzerManager"
	analyzerManagerLogDirName                 = "analyzerManagerLogs"
	JfUserEnvVariable                         = "JF_USER"
	JfPasswordEnvVariable                     = "JF_PASS"
	jfTokenEnvVariable                        = "JF_TOKEN"
	jfPlatformUrlEnvVariable                  = "JF_PLATFORM_URL"
	jfPlatformXrayUrlEnvVariable              = "JF_PLATFORM_XRAY_URL"
	jfXrayVersionEnvVariable                  = "JF_XRAY_VERSION"
	logDirEnvVariable                         = "AM_LOG_DIRECTORY"
	watchesEnvVariable                        = "AM_WATCHES"
	projectEnvVariable                        = "AM_PROJECT_KEY"
	gitRepoEnvVariable                        = "AM_GIT_REPO_VIOLATIONS"
	newFlowEnvVariable                        = "AM_DUMMY_MODE"
	NotEntitledExitCode                       = 31
	UnsupportedCommandExitCode                = 13
	UnsupportedOsExitCode                     = 55
	ErrFailedScannerRun                       = "failed to run %s scan. Exit code received: %s"
	JfrogCliAnalyzerManagerVersionEnvVariable = "JFROG_CLI_ANALYZER_MANAGER_VERSION"
	JfPackageManagerEnvVariable               = "AM_PACKAGE_MANAGER"
	JfLanguageEnvVariable                     = "AM_LANGUAGE"
	DiffScanEnvVariable                       = "AM_DIFF_SCAN"
	// #nosec G101 -- Not credentials.
	JfSecretValidationEnvVariable = "JF_VALIDATE_SECRETS"
)

const (
	NotDiffScanEnvValue        JasDiffScanEnvValue = ""
	FirstScanDiffScanEnvValue  JasDiffScanEnvValue = "first_scan"
	SecondScanDiffScanEnvValue JasDiffScanEnvValue = "second_scan"
)

type JasDiffScanEnvValue string

// scannersRequiredInstalledSoftware lists groups of executables needed by the scanner at runtime.
// Each inner slice represents a single capability, and  entry within a group can satisfies the requirement
var scannersRequiredInstalledSoftware = [][]string{
	{"git"},
	{"curl"},
}

var exitCodeErrorsMap = map[int]string{
	NotEntitledExitCode:        "got not entitled error from analyzer manager",
	UnsupportedCommandExitCode: "got unsupported scan command error from analyzer manager",
	UnsupportedOsExitCode:      "got unsupported operating system error from analyzer manager",
}

type AnalyzerManager struct {
	AnalyzerManagerFullPath string
	MultiScanId             string
}

func (am *AnalyzerManager) Exec(configFile, scanCommand, workingDir string, serverDetails *config.ServerDetails, envVars utils.EnvironmentVariables) (err error) {
	return am.ExecWithOutputFile(configFile, scanCommand, workingDir, "", serverDetails, envVars)
}

func (am *AnalyzerManager) ExecWithOutputFile(configFile, scanCommand, workingDir, outputFile string, serverDetails *config.ServerDetails, envVars utils.EnvironmentVariables) (err error) {
	var cmd *exec.Cmd
	multiScanId := envVars[utils.JfMsiEnvVariable]
	if len(outputFile) > 0 {
		log.Debug("Executing", am.AnalyzerManagerFullPath, scanCommand, configFile, outputFile, multiScanId)
		cmd = exec.Command(am.AnalyzerManagerFullPath, scanCommand, configFile, outputFile)
	} else {
		log.Debug("Executing", am.AnalyzerManagerFullPath, scanCommand, configFile, multiScanId)
		cmd = exec.Command(am.AnalyzerManagerFullPath, scanCommand, configFile)
	}
	defer func() {
		if cmd.ProcessState != nil && !cmd.ProcessState.Exited() {
			if killProcessError := cmd.Process.Kill(); errorutils.CheckError(killProcessError) != nil {
				err = errors.Join(err, killProcessError)
			}
		}
	}()
	cmd.Env = envVars.ToCommandEnvVars()
	cmd.Dir = workingDir
	output, err := cmd.CombinedOutput()
	if utils.IsCI() || err != nil {
		if len(output) > 0 {
			log.Debug(fmt.Sprintf("%s %q output: %s", workingDir, strings.Join(cmd.Args, " "), string(output)))
		}
		err = errorutils.CheckError(err)
	}
	return
}

func GetDiffScanTypeValue(diffScan bool, resultsToCompare *results.SecurityCommandResults) JasDiffScanEnvValue {
	if !diffScan {
		return NotDiffScanEnvValue
	}
	if resultsToCompare == nil {
		return FirstScanDiffScanEnvValue
	}
	return SecondScanDiffScanEnvValue
}

func getAnalyzerManagerDownloadPath(analyzerManagerVersion string) (string, error) {
	osAndArc, err := coreutils.GetOSAndArc()
	if err != nil {
		return "", err
	}
	return path.Join(analyzerManagerDownloadPath, analyzerManagerVersion, osAndArc, AnalyzerManagerZipName), nil
}

func GetAnalyzerManagerVersion() string {
	if isAnalyzerManagerVersionPinned() {
		return os.Getenv(JfrogCliAnalyzerManagerVersionEnvVariable)
	}
	return defaultAnalyzerManagerVersion
}

func isAnalyzerManagerVersionPinned() bool {
	return os.Getenv(JfrogCliAnalyzerManagerVersionEnvVariable) != ""
}

func GetAnalyzerManagerDirAbsolutePath() (string, error) {
	jfrogDir, err := config.GetJfrogDependenciesPath()
	if err != nil {
		return "", err
	}
	return filepath.Join(jfrogDir, analyzerManagerDirName), nil
}

func GetAnalyzerManagerExecutable() (analyzerManagerPath string, err error) {
	analyzerManagerDir, err := GetAnalyzerManagerDirAbsolutePath()
	if err != nil {
		return "", err
	}
	analyzerManagerPath = filepath.Join(analyzerManagerDir, GetAnalyzerManagerExecutableName())
	var exists bool
	if exists, err = fileutils.IsFileExists(analyzerManagerPath, false); err != nil {
		return
	}
	if !exists {
		err = fmt.Errorf("unable to locate the analyzer manager package at %s. Advanced security scans cannot be performed without this package", analyzerManagerPath)
	}
	return analyzerManagerPath, err
}

func GetAnalyzerManagerExecutableName() string {
	analyzerManager := analyzerManagerExecutableName
	if coreutils.IsWindows() {
		return analyzerManager + ".exe"
	}
	return analyzerManager
}

func GetAnalyzerManagerEnvVariables(serverDetails *config.ServerDetails) (envVars utils.EnvironmentVariables, err error) {
	envVars = utils.EnvironmentVariables{
		JfUserEnvVariable:            serverDetails.User,
		JfPasswordEnvVariable:        serverDetails.Password,
		jfPlatformUrlEnvVariable:     serverDetails.Url,
		jfPlatformXrayUrlEnvVariable: serverDetails.XrayUrl,
		jfTokenEnvVariable:           serverDetails.AccessToken,
	}
	if !utils.IsCI() {
		analyzerManagerLogFolder, err := coreutils.CreateDirInJfrogHome(filepath.Join(coreutils.JfrogLogsDirName, analyzerManagerLogDirName))
		if err != nil {
			return nil, err
		}
		envVars[logDirEnvVariable] = analyzerManagerLogFolder
	}
	return
}

func ParseAnalyzerManagerError(scanner jasutils.JasScanType, err error) (formatErr error) {
	if err == nil {
		return
	}
	if exitCodeDescription, exitCodeExists := exitCodeErrorsMap[GetAnalyzerManagerExitCode(err)]; exitCodeExists {
		log.Warn(exitCodeDescription)
		return nil
	}
	return fmt.Errorf(ErrFailedScannerRun, scanner, err.Error())
}

func GetAnalyzerManagerExitCode(err error) int {
	var exitError *exec.ExitError
	if errors.As(err, &exitError) {
		return exitError.ExitCode()
	}
	if err != nil {
		// An exit code of -1 is used to indicate that an error occurred before the command was executed or that the exit code could not be determined.
		return -1
	}
	return 0
}

// Download the AnalyzerManager executable if not cached locally, from the given remote repository, the JFROG_CLI_RELEASES_REPO remote repository or jfrog releases.
// When the encrypted Analyzer Manager cannot be downloaded or decrypted, the last unencrypted version is downloaded instead.
// Returns the version of the Analyzer Manager that is ready to run.
func DownloadAnalyzerManagerIfNeeded(remoteRepo string, serverDetails *config.ServerDetails, projectKey string, threadId int) (string, error) {
	analyzerManagerDir, err := GetAnalyzerManagerDirAbsolutePath()
	if err != nil {
		return "", err
	}
	analyzerManagerVersion := GetAnalyzerManagerVersion()
	if utils.IsCachedWithoutVerification("Analyzer Manager", analyzerManagerVersion, filepath.Join(analyzerManagerDir, GetAnalyzerManagerExecutableName())) {
		return analyzerManagerVersion, nil
	}
	if !version.NewVersion(analyzerManagerVersion).AtLeast(firstEncryptedAnalyzerManagerVersion) {
		err = downloadAnalyzerManagerIfNeeded(analyzerManagerVersion, analyzerManagerDir, remoteRepo, serverDetails, threadId)
	} else if err = DownloadEncryptedAnalyzerManagerIfNeeded(analyzerManagerVersion, analyzerManagerDir, remoteRepo, serverDetails, projectKey, threadId); err != nil && !isAnalyzerManagerVersionPinned() {
		log.Warn(fmt.Sprintf("Using an older Analyzer Manager (%s) because Analyzer Manager %s couldn't be retrieved: %s. Check the JAS entitlement and the connection to Xray.", lastUnencryptedAnalyzerManagerVersion, analyzerManagerVersion, err.Error()))
		analyzerManagerVersion = lastUnencryptedAnalyzerManagerVersion
		err = downloadAnalyzerManagerIfNeeded(analyzerManagerVersion, analyzerManagerDir, remoteRepo, serverDetails, threadId)
	}
	if err != nil {
		return "", err
	}
	return analyzerManagerVersion, nil
}

func DownloadEncryptedAnalyzerManagerIfNeeded(analyzerManagerVersion, analyzerManagerDir, remoteRepo string, serverDetails *config.ServerDetails, projectKey string, threadId int) error {
	downloadPath, err := getAnalyzerManagerDownloadPath(analyzerManagerVersion)
	if err != nil {
		return err
	}
	analyzerManager, err := utils.GetRemoteResource("Analyzer Manager", downloadPath, remoteRepo, serverDetails)
	if err != nil {
		return err
	}
	if cached, err := analyzerManager.IsCached(analyzerManagerDir); err != nil || cached {
		return err
	}
	decryptionKey, err := getAnalyzerManagerKey(serverDetails, projectKey)
	if err != nil {
		return err
	}
	return analyzerManager.Download(analyzerManagerDir, AnalyzerManagerZipName, true, threadId, decryptionKey)
}

func downloadAnalyzerManagerIfNeeded(analyzerManagerVersion, analyzerManagerDir, remoteRepo string, serverDetails *config.ServerDetails, threadId int) error {
	downloadPath, err := getAnalyzerManagerDownloadPath(analyzerManagerVersion)
	if err != nil {
		return err
	}
	return utils.DownloadResourceFromPlatformIfNeeded("Analyzer Manager", downloadPath, analyzerManagerDir, AnalyzerManagerZipName, true, remoteRepo, serverDetails, threadId)
}

func establishPipeToFile(dst io.WriteCloser, src io.Reader) {
	defer func() {
		if err := dst.Close(); err != nil {
			log.Error(fmt.Sprintf("Error closing pipe: %v", err))
		}
	}()
	_, err := io.Copy(dst, src)
	if err != nil {
		log.Error("Error establishing pipe")
	}
}

func establishPipeFromFile(dst io.Writer, src io.ReadCloser) {
	defer func() {
		if err := src.Close(); err != nil {
			log.Error(fmt.Sprintf("Error closing pipe: %v", err))
		}
	}()
	_, err := io.Copy(dst, src)
	if err != nil {
		log.Error("Error establishing pipe")
	}
}

// RunAnalyzerManagerWithPipes runs the analyzer manager with the given command and pipes for stdin, stdout, and stderr.
// timeout is in seconds; if 0 or negative, the command runs until completion.
func RunAnalyzerManagerWithPipes(env utils.EnvironmentVariables, cmd string, inputPipe io.Reader, outputPipe io.Writer, errorPipe io.Writer, timeout int, args ...string) error {
	amPath, err := GetAnalyzerManagerExecutable()
	if err != nil {
		return err
	}

	allArgs := append([]string{cmd}, args...)
	log.Info(fmt.Sprintf("Launching: %s; command %s; arguments %v", amPath, cmd, args))
	command := exec.Command(amPath, allArgs...)
	command.Env = env.ToCommandEnvVars()
	SetProcessGroupAttr(command)

	stdin, pipeErr := command.StdinPipe()
	if pipeErr != nil {
		log.Error(fmt.Sprintf("Error creating stdin pipe: %v", pipeErr))
		return pipeErr
	}
	defer func() {
		if err := stdin.Close(); err != nil {
			log.Error(fmt.Sprintf("Error closing stdin pipe: %v", err))
		}
	}()

	stdout, pipeErr := command.StdoutPipe()
	if pipeErr != nil {
		log.Error(fmt.Sprintf("Error creating stdout pipe: %v", pipeErr))
		return pipeErr
	}
	defer func() {
		if err := stdout.Close(); err != nil {
			log.Error(fmt.Sprintf("Error closing stdout pipe: %v", err))
		}
	}()

	stderr, pipeErr := command.StderrPipe()
	if pipeErr != nil {
		log.Error(fmt.Sprintf("Error creating stderr pipe: %v", pipeErr))
		return pipeErr
	}
	defer func() {
		if err := stderr.Close(); err != nil {
			log.Error(fmt.Sprintf("Error closing stderr pipe: %v", err))
		}
	}()

	go establishPipeToFile(stdin, inputPipe)
	go establishPipeFromFile(errorPipe, stderr)
	go establishPipeFromFile(outputPipe, stdout)

	if startErr := command.Start(); startErr != nil {
		log.Error(fmt.Sprintf("Error starting subprocess: %v", startErr))
		return startErr
	}

	var waitErr error
	if timeout > 0 {
		waitCh := make(chan error, 1)
		go func() {
			waitCh <- command.Wait()
		}()
		select {
		case waitErr = <-waitCh:
		case <-time.After(time.Duration(timeout) * time.Second):
			log.Warn("Timeout reached")
			KillProcessTree(command.Process)
			return nil
		}
	} else {
		waitErr = command.Wait()
	}

	if waitErr != nil {
		log.Error(fmt.Sprintf("Error waiting for subprocess: %v", waitErr))
		return waitErr
	}
	return nil
}

// RunAnalyzerManagerWithPipesAndDownload downloads the analyzer manager if needed and runs the command with pipes.
func RunAnalyzerManagerWithPipesAndDownload(serverDetails *config.ServerDetails, envVars utils.EnvironmentVariables, cmd string, inputPipe io.Reader, outputPipe io.Writer, errorPipe io.Writer, timeout int, args ...string) error {
	if _, err := DownloadAnalyzerManagerIfNeeded("", serverDetails, "", 0); err != nil {
		return fmt.Errorf("failed to download Analyzer Manager: %w", err)
	}
	return RunAnalyzerManagerWithPipes(envVars, cmd, inputPipe, outputPipe, errorPipe, timeout, args...)
}

func ValidateRequiredInstalledSoftware() (err error) {
	for _, alternatives := range scannersRequiredInstalledSoftware {
		if !isAnySoftwareInstalled(alternatives) {
			err = errors.Join(err, formatMissingSoftwareError(alternatives))
		}
	}
	return
}

func isAnySoftwareInstalled(alternatives []string) bool {
	for _, software := range alternatives {
		if softwarePath, e := exec.LookPath(software); e == nil && softwarePath != "" {
			return true
		}
	}
	return false
}

func formatMissingSoftwareError(alternatives []string) error {
	if len(alternatives) == 1 {
		return fmt.Errorf("could not find the required '%s' executable in the system PATH to run the Advanced Security Scans", alternatives[0])
	}
	quoted := make([]string, len(alternatives))
	for i, alt := range alternatives {
		quoted[i] = "'" + alt + "'"
	}
	return fmt.Errorf("could not find any of the required executables (%s) in the system PATH to run the Advanced Security Scans", strings.Join(quoted, ", "))
}
