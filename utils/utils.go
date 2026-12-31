package utils

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/CycloneDX/cyclonedx-go"
	xscutils "github.com/jfrog/jfrog-client-go/xsc/services/utils"
	orderedJson "github.com/virtuald/go-ordered-json"

	"github.com/jfrog/jfrog-client-go/utils/io/fileutils"
	"github.com/jfrog/jfrog-client-go/utils/log"
	"golang.org/x/exp/slices"

	"time"

	biutils "github.com/jfrog/build-info-go/utils"
	"github.com/jfrog/gofrog/datastructures"
	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-cli-core/v2/utils/coreutils"
	"github.com/jfrog/jfrog-cli-core/v2/utils/dependencies"
	clientutils "github.com/jfrog/jfrog-client-go/utils"
	"github.com/jfrog/jfrog-client-go/utils/errorutils"
)

const (
	NodeModulesPattern = "**/*node_modules*/**"
	JfMsiEnvVariable   = "JF_MSI"

	BaseDocumentationURL = "https://docs.jfrog.com/security/docs/"
	JasInfoURL           = BaseDocumentationURL + "advanced-security"

	EntitlementsMinVersion            = "3.66.5"
	GitRepoKeyAnalyticsMinXrayVersion = "3.114.0"
	ExternalAnalyticsMinXrayVersion   = "3.152.3"
	StaticScanMinVersion              = "3.133.0"
	XrayCdxUploadMinVersion           = "3.155.0"
	DefaultXrayCdxUploadRepoName      = "cli-scan-results"

	XrayToolName = "JFrog Xray Scanner"

	JfrogExternalRunIdEnv   = "JFROG_CLI_USAGE_RUN_ID"
	JfrogExternalJobIdEnv   = "JFROG_CLI_USAGE_JOB_ID"
	JfrogExternalGitRepoEnv = "JFROG_CLI_USAGE_GIT_REPO"

	CurrentGithubWorkflowNameEnvVar      = "GITHUB_WORKFLOW"
	CurrentGithubWorkflowRunNumberEnvVar = "GITHUB_RUN_NUMBER"
	CurrentGithubWorkflowWorkspaceEnvVar = "GITHUB_WORKSPACE"
	CurrentGithubWorkflowJobEnvVar       = "GITHUB_JOB"
	CurrentGithubShaEnvVar               = "GITHUB_SHA"

	IsAllowEmojis = "JF_ALLOW_EMOJIS"

	jfrogCliSkipDependenciesChecksumVerificationEnvVariable = "JFROG_CLI_SKIP_DEPENDENCIES_CHECKSUM_VERIFICATION"
)

var (
	// Exclude pattern for files.
	DefaultJasExcludePatterns = []string{"**/*.git/**", "**/*test*/**", "**/*venv*/**", NodeModulesPattern, "**/target/**", "**/dist/**"}
	// Exclude pattern for directories.
	DefaultScaExcludePatterns = []string{"*.git", "*node_modules*", "*target*", "*venv*", "*test*", "dist"}
)

const (
	ContextualAnalysisScan    SubScanType = "contextual_analysis"
	ScaScan                   SubScanType = "sca"
	IacScan                   SubScanType = "iac"
	SastScan                  SubScanType = "sast"
	SecretsScan               SubScanType = "secrets"
	ServicesScan              SubScanType = "services"
	SecretTokenValidationScan SubScanType = "secrets_token_validation"
	MaliciousCodeScan         SubScanType = "malicious_code"
)

var subScanTypeToText = map[SubScanType]string{
	ContextualAnalysisScan: "Contextual Analysis",
	ScaScan:                "SCA",
	IacScan:                "IaC",
	SastScan:               "SAST",
	SecretsScan:            "Secrets",
	ServicesScan:           "Services",
	MaliciousCodeScan:      "Malicious Code",
}

func (subScan SubScanType) ToTextString() string {
	if text, ok := subScanTypeToText[subScan]; ok {
		return text
	}
	return string(subScan)
}

type SubScanType string

func (s SubScanType) String() string {
	return string(s)
}

func SubScanTypesToStrings(scanTypes []SubScanType) []string {
	if len(scanTypes) == 0 {
		return nil
	}
	strs := make([]string, len(scanTypes))
	for i, t := range scanTypes {
		strs[i] = t.String()
	}
	return strs
}

const (
	SourceCode  CommandType = "source_code"
	Binary      CommandType = "binary"
	DockerImage CommandType = "docker_image"
	Build       CommandType = "build"
	Curation    CommandType = "curation"
	SBOM        CommandType = "SBOM"
	Cluster     CommandType = "cluster"
)

type CommandType string

func (s CommandType) IsTargetBinary() bool {
	return s == Binary || s == DockerImage
}

func GetAllSupportedScans() []SubScanType {
	return []SubScanType{ScaScan, ContextualAnalysisScan, IacScan, SastScan, SecretsScan, ServicesScan, SecretTokenValidationScan, MaliciousCodeScan}
}

// IsScanRequested returns true if the scan is requested, otherwise false. If requestedScans is empty, all scans are considered requested.
func IsScanRequested(cmdType CommandType, subScan SubScanType, centralConfigRequestedParam *bool, requestedScans ...SubScanType) bool {
	if centralConfigRequestedParam != nil {
		return *centralConfigRequestedParam
	}
	if cmdType.IsTargetBinary() && (subScan == IacScan || subScan == SastScan || subScan == ServicesScan) {
		return false
	}
	if subScan == MaliciousCodeScan {
		// Scan not requested by default, needs to be specified directly to run it
		return slices.Contains(requestedScans, subScan)
	}
	return len(requestedScans) == 0 || slices.Contains(requestedScans, subScan)
}

func getScanFindingName(scanType SubScanType) string {
	if scanType == SecretsScan || scanType == ServicesScan {
		return fmt.Sprintf("%s exposures", subScanTypeToText[scanType])
	}
	return fmt.Sprintf("%s vulnerabilities", subScanTypeToText[scanType])
}

func GetScanStartLog(scanType SubScanType, target string, targetCount, threadId int) string {
	logPrefix := ""
	if threadId >= 0 {
		logPrefix = clientutils.GetLogMsgPrefix(threadId, false)
	}
	if targetCount > 1 {
		return logPrefix + fmt.Sprintf("Running %s scan on target '%s'...", subScanTypeToText[scanType], target)
	}
	return logPrefix + fmt.Sprintf("Running %s scan...", subScanTypeToText[scanType])
}

func GetScanFindingsLog(scanType SubScanType, vulnerabilitiesCount int, scanStartTime time.Time, threadId int) string {
	logPrefix := ""
	if threadId >= 0 {
		logPrefix = clientutils.GetLogMsgPrefix(threadId, false)
	}
	if vulnerabilitiesCount == 0 {
		return logPrefix + fmt.Sprintf("No %s were found (duration %s)", getScanFindingName(scanType), time.Since(scanStartTime).String())
	}
	return logPrefix + fmt.Sprintf("Found %d %s (duration %s)", vulnerabilitiesCount, getScanFindingName(scanType), time.Since(scanStartTime).String())
}

func IsCI() bool {
	return strings.ToLower(os.Getenv(coreutils.CI)) == "true"
}

// UniqueIntersection returns a new slice of strings that contains elements from both input slices without duplicates
func UniqueIntersection[T comparable](arr []T, others ...T) []T {
	uniqueSet := datastructures.MakeSetFromElements(arr...)
	uniqueIntersection := datastructures.MakeSet[T]()
	for _, other := range others {
		if exist := uniqueSet.Exists(other); exist {
			uniqueIntersection.Add(other)
		}
	}
	return uniqueIntersection.ToSlice()
}

// UniqueUnion returns a new slice of strings that contains elements from the input slice and the elements provided without duplicates
func UniqueUnion[T comparable](arr []T, elements ...T) []T {
	uniqueSet := datastructures.MakeSetFromElements(arr...)
	uniqueSet.AddElements(elements...)
	return uniqueSet.ToSlice()
}

func GetAsJsonBytes(output interface{}, escapeValues, indent bool) (results []byte, err error) {
	if escapeValues {
		if results, err = orderedJson.Marshal(output); errorutils.CheckError(err) != nil {
			return
		}
	} else {
		buffer := &bytes.Buffer{}
		encoder := json.NewEncoder(buffer)
		encoder.SetEscapeHTML(false)
		if err = encoder.Encode(output); err != nil {
			return
		}
		results = buffer.Bytes()
	}
	if indent {
		return doIndent(results)
	}
	return
}

func doIndent(bytesRes []byte) ([]byte, error) {
	var content bytes.Buffer
	if err := json.Indent(&content, bytesRes, "", "  "); errorutils.CheckError(err) != nil {
		return content.Bytes(), err
	}
	return content.Bytes(), nil
}

func GetAsJsonString(output interface{}, escapeValues, indent bool) (string, error) {
	results, err := GetAsJsonBytes(output, escapeValues, indent)
	if err != nil {
		return "", err
	}
	return string(results), nil
}

func NewStringPtr(v string) *string {
	return &v
}

func NewBoolPtr(v bool) *bool {
	return &v
}

func NewIntPtr(v int) *int {
	return &v
}

func NewInt64Ptr(v int64) *int64 {
	return &v
}

func NewFloat64Ptr(v float64) *float64 {
	return &v
}

func NewStrPtr(v string) *string {
	return &v
}

func Md5Hash(values ...string) (string, error) {
	return toHash(crypto.MD5, values...)
}

func Sha1Hash(values ...string) (string, error) {
	return toHash(crypto.SHA1, values...)
}

func Sha256Hash(values ...string) (string, error) {
	return toHash(crypto.SHA256, values...)
}

func FileSha256(filePath string) (string, error) {
	// Read the file content
	content, err := fileutils.ReadFile(filePath)
	if err != nil {
		return "", fmt.Errorf("failed to read file %s: %w", filePath, err)
	}
	return Sha256Hash(string(content))
}

func toHash(hash crypto.Hash, values ...string) (string, error) {
	h := hash.New()
	for _, ob := range values {
		_, err := fmt.Fprint(h, ob)
		if err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type EnvironmentVariables map[string]string

func (envVars EnvironmentVariables) ToCommandEnvVars() []string {
	converted := make([]string, 0, len(envVars))
	for key, value := range envVars {
		converted = append(converted, fmt.Sprintf("%s=%s", key, value))
	}
	return converted
}

func (envVars EnvironmentVariables) ToString() string {
	envVarsStr := []string{}
	for key, value := range envVars {
		envVarsStr = append(envVarsStr, fmt.Sprintf("%s=%s", key, MaskSensitiveData(key, value)))
	}
	return strings.Join(envVarsStr, "\n")
}

func MaskSensitiveData(flagName, flagValue string) (masked string) {
	// Mask url if required
	if strings.Contains(strings.ToLower(flagName), "url") {
		// Regex to match credentials in URL: http(s)://username:password@host...
		re := regexp.MustCompile(`(https?://)([^:/\s]+):([^@/\s]+)@`)
		masked = re.ReplaceAllString(flagValue, `${1}${2}:****@`)
		return masked
	}
	// Mask password, token, key, passphrase flags
	lowerFlagName := strings.ToLower(flagName)
	if strings.Contains(lowerFlagName, "password") || strings.Contains(lowerFlagName, "passphrase") ||
		strings.Contains(lowerFlagName, "token") || strings.Contains(lowerFlagName, "key") {
		return "****"
	}
	// Return original input if no masking required
	return flagValue
}

// []string (key=value format) to map[string]string
func ToEnvVarsMap(envVars []string) (converted map[string]string) {
	converted = make(map[string]string)
	for _, envVar := range envVars {
		key, value := splitEnvVar(envVar)
		converted[key] = value
	}
	return
}

// Merge multiple maps into one, the last map will override the previous ones
func MergeMaps(maps ...map[string]string) map[string]string {
	merged := make(map[string]string)
	for _, m := range maps {
		for k, v := range m {
			merged[k] = v
		}
	}
	return merged
}

func splitEnvVar(envVar string) (key, value string) {
	split := strings.Split(envVar, "=")
	if len(split) == 1 {
		return split[0], ""
	}
	return split[0], strings.Join(split[1:], "=")
}

func ReadSbomFromFile(cdxFilePath string) (bom *cyclonedx.BOM, err error) {
	bom = cyclonedx.NewBOM()
	file, err := os.Open(cdxFilePath)
	if errorutils.CheckError(err) != nil {
		return nil, fmt.Errorf("failed to open cdx file %s: %w", cdxFilePath, err)
	}
	defer func() {
		err = errors.Join(err, file.Close())
	}()
	if err = cyclonedx.NewBOMDecoder(file, cyclonedx.BOMFileFormatJSON).Decode(bom); err != nil {
		return nil, fmt.Errorf("failed to decode provided cdx file %s: %w", cdxFilePath, err)
	}
	return bom, nil
}

func DumpCdxContentToFile(bom *cyclonedx.BOM, scanResultsOutputDir, filePrefix string, threadId int) (pathToSave string, err error) {
	logPrefix := ""
	if threadId >= 0 {
		logPrefix = clientutils.GetLogMsgPrefix(threadId, false)
	}
	pathToSave = filepath.Join(scanResultsOutputDir, fmt.Sprintf("%s_%s.cdx.json", filePrefix, GetCurrentTimeUnix()))
	log.Debug(fmt.Sprintf("%sScans output directory was provided, saving CycloneDX SBOM to file '%s'...", logPrefix, pathToSave))
	return pathToSave, SaveCdxContentToFile(pathToSave, bom)
}

func SaveCdxContentToFile(pathToSave string, bom *cyclonedx.BOM) (err error) {
	file, err := os.Create(pathToSave)
	if err != nil {
		return errorutils.CheckError(err)
	}
	defer func() {
		err = errors.Join(err, file.Close())
	}()
	return cyclonedx.NewBOMEncoder(file, cyclonedx.BOMFileFormatJSON).SetPretty(true).Encode(bom)
}

func DumpCdxJsonContentToFile(fileContent []byte, scanResultsOutputDir, filePrefix string, threadId int) (resultsFileFullPath string, err error) {
	return DumpContentToFile(fileContent, scanResultsOutputDir, filePrefix, "cdx.json", threadId)
}

func DumpJsonContentToFile(fileContent []byte, scanResultsOutputDir string, scanType string, threadId int) (err error) {
	_, err = DumpContentToFile(fileContent, scanResultsOutputDir, scanType, "json", threadId)
	return
}

func DumpSarifContentToFile(fileContent []byte, scanResultsOutputDir string, scanType string, threadId int) (err error) {
	_, err = DumpContentToFile(fileContent, scanResultsOutputDir, scanType, "sarif", threadId)
	return
}

func DumpContentToFile(fileContent []byte, scanResultsOutputDir string, prefix, suffix string, threadId int) (resultsFileFullPath string, err error) {
	logPrefix := ""
	if threadId >= 0 {
		logPrefix = clientutils.GetLogMsgPrefix(threadId, false)
	}
	resultsFileFullPath = filepath.Join(scanResultsOutputDir, BuildResultFileName(prefix, suffix))
	log.Debug(fmt.Sprintf("%sScans output directory was provided, saving %s scan results to file '%s'...", logPrefix, prefix, resultsFileFullPath))
	if err = os.WriteFile(resultsFileFullPath, fileContent, 0644); errorutils.CheckError(err) != nil {
		return "", fmt.Errorf("failed to write %s scan results to file: %s", prefix, err.Error())
	}
	return
}

func BuildResultFileName(prefix, suffix string) string {
	return fmt.Sprintf("%s_%s.%s", strings.ToLower(prefix), GetCurrentTimeUnix(), suffix)
}

func GetCurrentTimeUnix() string {
	return fmt.Sprintf("%d", time.Now().UnixMilli())
}

// Returns the key for the git reop Url, as expected by the Analyzer Manager and the Analytics event report
func GetGitRepoUrlKey(gitRepoHttpsCloneUrl string) string {
	if gitRepoHttpsCloneUrl == "" {
		return ""
	}
	return xscutils.GetGitRepoUrlKey(gitRepoHttpsCloneUrl)
}

func IsCachedWithoutVerification(resourceName, expectedVersion, executablePath string) bool {
	value := os.Getenv(jfrogCliSkipDependenciesChecksumVerificationEnvVariable)
	if value == "" {
		return false
	}
	skip, err := strconv.ParseBool(value)
	if err != nil {
		log.Warn(fmt.Sprintf("Invalid value '%s' for %s, expected true or false. Verifying the '%s' remotely.", value, jfrogCliSkipDependenciesChecksumVerificationEnvVariable, resourceName))
		return false
	}
	if !skip {
		return false
	}
	if exists, err := fileutils.IsFileExists(executablePath, false); err != nil || !exists {
		log.Warn(fmt.Sprintf("%s is enabled, but the '%s' executable was not found in the cache. Downloading it.", jfrogCliSkipDependenciesChecksumVerificationEnvVariable, resourceName))
		return false
	}
	log.Warn(fmt.Sprintf("Using the cached '%s' without remote verification (%s). It is not verified to be version %s. After a CLI upgrade, replace the cached dependency, otherwise an outdated version is used.", resourceName, jfrogCliSkipDependenciesChecksumVerificationEnvVariable, expectedVersion))
	return true
}

func DownloadResourceFromPlatformIfNeeded(resourceName, downloadPath, targetDir, targetArtifactName string, explodeArtifact bool, remoteRepo string, remoteServerDetails *config.ServerDetails, threadId int) error {
	resource, err := GetRemoteResource(resourceName, downloadPath, remoteRepo, remoteServerDetails)
	if err != nil {
		return err
	}
	if cached, err := resource.IsCached(targetDir); err != nil || cached {
		return err
	}
	return resource.Download(targetDir, targetArtifactName, explodeArtifact, threadId, nil)
}

type RemoteResource struct {
	name          string
	serverDetails *config.ServerDetails
	path          string
	details       *fileutils.FileDetails
}

// Get the details of the resource from the JPD / Releases remote it is downloaded from.
func GetRemoteResource(resourceName, downloadPath, remoteRepo string, remoteServerDetails *config.ServerDetails) (*RemoteResource, error) {
	rtDetails, remotePath, fallbackRemotePath, err := GetReleasesRemoteDetails(resourceName, downloadPath, remoteRepo, remoteServerDetails)
	if err != nil {
		return nil, err
	}
	client, httpClientDetails, err := dependencies.CreateHttpClient(rtDetails)
	if err != nil {
		return nil, err
	}
	downloadUrl := rtDetails.ArtifactoryUrl + remotePath
	remoteFileDetails, _, err := client.GetRemoteFileDetails(downloadUrl, &httpClientDetails)
	if err != nil && fallbackRemotePath != "" && isLayoutMismatchError(err) {
		fallbackUrl := rtDetails.ArtifactoryUrl + fallbackRemotePath
		var fallbackErr error
		if remoteFileDetails, _, fallbackErr = client.GetRemoteFileDetails(fallbackUrl, &httpClientDetails); fallbackErr != nil {
			return nil, fmt.Errorf("couldn't get remote file details for %s: %w; and for %s: %w", downloadUrl, err, fallbackUrl, fallbackErr)
		}
		remotePath = fallbackRemotePath
	} else if err != nil {
		return nil, fmt.Errorf("couldn't get remote file details for %s: %s", downloadUrl, err.Error())
	}
	return &RemoteResource{name: resourceName, serverDetails: rtDetails, path: remotePath, details: remoteFileDetails}, nil
}

// A wrong repository layout returns 404, or 403 when the user's permissions cover only specific folders of the repository.
func isLayoutMismatchError(err error) bool {
	var httpErr *errorutils.HttpResponseError
	return errors.As(err, &httpErr) && (httpErr.StatusCode == http.StatusNotFound || httpErr.StatusCode == http.StatusForbidden)
}

// Returns true when targetDir already holds the latest version of the resource.
func (rr *RemoteResource) IsCached(targetDir string) (bool, error) {
	return isArtifactChecksumsMatch(rr.details, filepath.Join(targetDir, dependencies.ChecksumFileName), true)
}

// When decryptionKey is set, the downloaded archive is decrypted before it is extracted.
func (rr *RemoteResource) Download(targetDir, targetArtifactName string, explodeArtifact bool, threadId int, decryptionKey []byte) (err error) {
	log.Info(clientutils.GetLogMsgPrefix(threadId, false) + fmt.Sprintf("The '%s' app is not cached locally. Downloading it now...", rr.name))
	if decryptionKey == nil {
		err = dependencies.DownloadDependency(rr.serverDetails, rr.path, filepath.Join(targetDir, targetArtifactName), explodeArtifact)
	} else {
		err = downloadEncryptedArchive(rr.serverDetails, rr.path, targetDir, targetArtifactName, explodeArtifact, decryptionKey)
	}
	if err != nil {
		return err
	}
	return dependencies.CreateChecksumFile(filepath.Join(targetDir, dependencies.ChecksumFileName), rr.details.Checksum.Sha256)
}

func downloadEncryptedArchive(rtDetails *config.ServerDetails, remotePath, targetDir, archiveName string, explodeArchive bool, decryptionKey []byte) (err error) {
	tempDirPath, err := fileutils.CreateTempDir()
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, fileutils.RemoveTempDir(tempDirPath))
	}()
	encryptedArchivePath := filepath.Join(tempDirPath, "encrypted", archiveName)
	if err = dependencies.DownloadDependency(rtDetails, remotePath, encryptedArchivePath, false); err != nil {
		return err
	}
	decryptedDirPath := filepath.Join(tempDirPath, "decrypted")
	if err = errorutils.CheckError(os.Mkdir(decryptedDirPath, 0700)); err != nil {
		return err
	}
	if err = decryptAesCtrFile(decryptionKey, encryptedArchivePath, filepath.Join(decryptedDirPath, archiveName)); err != nil {
		return err
	}
	if explodeArchive {
		if err = clientutils.ExtractArchive(decryptedDirPath, archiveName, archiveName, "", false); err != nil {
			return fmt.Errorf("failed to extract the decrypted %s, the decryption key may be wrong: %w", archiveName, err)
		}
	}
	if err = coreutils.SetPermissionsRecursively(decryptedDirPath, 0755); err != nil {
		return err
	}
	return biutils.CopyDir(decryptedDirPath, targetDir, true, nil)
}

func isArtifactChecksumsMatch(remoteFileDetails *fileutils.FileDetails, localFilePath string, contentIsTheChecksum bool) (match bool, err error) {
	if remoteFileDetails == nil {
		return false, fmt.Errorf("remote file details are nil for %s", localFilePath)
	}
	// Find current checksum.
	if exist, err := fileutils.IsFileExists(localFilePath, false); err != nil || !exist {
		return false, err
	}
	// Read the file content
	content, err := fileutils.ReadFile(localFilePath)
	if err != nil {
		return false, fmt.Errorf("failed to read file %s: %w", localFilePath, err)
	}
	if contentIsTheChecksum {
		// File content is the checksum value, compare the local checksum with the remote one.
		return remoteFileDetails.Checksum.Sha256 == string(content), nil
	}
	// File content is the actual file, calculate the checksum and compare it with the remote one.
	sha256, err := Sha256Hash(string(content))
	if err != nil {
		return false, fmt.Errorf("failed to calculate the local file checksum: %w", err)
	}
	return remoteFileDetails.Checksum.Sha256 == sha256, nil
}

// LineDecoratorWriter is a line decorator that writes each line to the underlying writer with an optional prefix and suffix.
type LineDecoratorWriter struct {
	mu     sync.Mutex
	w      io.Writer
	prefix []byte
	suffix []byte
	buf    []byte
}

// NewLineDecoratorWriter returns a writer that decorates each line with the given prefix and suffix.
// Use empty string for prefix or suffix to omit. E.g. NewLineDecoratorWriter(w, "{", "}") wraps each line as "{ line }".
func NewLineDecoratorWriter(w io.Writer, prefix, suffix string) *LineDecoratorWriter {
	return &LineDecoratorWriter{
		w:      w,
		prefix: []byte(prefix),
		suffix: []byte(suffix),
	}
}

func (p *LineDecoratorWriter) Write(data []byte) (n int, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	n = len(data)
	p.buf = append(p.buf, data...)
	for {
		i := bytes.IndexByte(p.buf, '\n')
		if i < 0 {
			return n, nil
		}
		line := p.buf[:i+1] // includes \n
		p.buf = p.buf[i+1:]
		lineWithoutNewline := line[:len(line)-1]
		if _, err = p.w.Write(p.prefix); err != nil {
			return 0, err
		}
		if _, err = p.w.Write(lineWithoutNewline); err != nil {
			return 0, err
		}
		if _, err = p.w.Write(p.suffix); err != nil {
			return 0, err
		}
		if _, err = p.w.Write([]byte{'\n'}); err != nil {
			return 0, err
		}
	}
}

func ElementsEqual[T comparable](slice1 []T, slice2 []T) bool {
	if len(slice1) != len(slice2) {
		return false
	}
	freq := make(map[T]int, len(slice1))
	for _, v := range slice1 {
		freq[v]++
	}
	for _, v := range slice2 {
		freq[v]--
		if freq[v] < 0 {
			return false
		}
	}
	return true
}

// ReadRegularFile reads a regular, non-symlink file of at most limit bytes. Lstat rejects symlinks, FIFOs and other
// special files before the open, so the read can neither follow a link nor block on a pipe.
func ReadRegularFile(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds the size limit", filepath.Base(path))
	}
	return data, nil
}

// OutputDirOptions are the rules ResolveOutputDir applies to a directory the user gave.
type OutputDirOptions struct {
	// MustBeEmpty refuses an existing directory that holds anything, so a result of an earlier run is never read as this run's.
	MustBeEmpty bool
	// MustBePrivate refuses, on unix, an existing directory that is group or world writable, so another user cannot plant a file in it.
	MustBePrivate bool
}

// ResolveOutputDir returns the directory a command writes its results to. When dir is empty a CLI temp directory is created (and never
// deleted: it holds the results). A missing dir is created, private (0700). An existing dir must be a directory and meet opts.
func ResolveOutputDir(dir string, opts OutputDirOptions) (string, error) {
	if dir == "" {
		return fileutils.CreateTempDir()
	}
	info, statErr := os.Stat(dir)
	switch {
	case statErr == nil:
		if !info.IsDir() {
			return "", errorutils.CheckErrorf("the output directory %q is not a directory", dir)
		}
		if opts.MustBePrivate && runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
			return "", errorutils.CheckErrorf("the output directory %q is group or world writable (mode %04o); use a private directory (chmod 700)", dir, info.Mode().Perm())
		}
		if opts.MustBeEmpty {
			entries, err := os.ReadDir(dir)
			if err != nil {
				return "", errorutils.CheckError(err)
			}
			if len(entries) > 0 {
				return "", errorutils.CheckErrorf("the output directory %q is not empty: use an empty or a new directory so results of an earlier run are never used", dir)
			}
		}
		return dir, nil
	case !os.IsNotExist(statErr):
		return "", errorutils.CheckError(statErr)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", errorutils.CheckError(err)
	}
	return dir, nil
}
