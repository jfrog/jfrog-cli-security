package java

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"

	"github.com/jfrog/jfrog-cli-security/utils/xray"

	"github.com/jfrog/build-info-go/build"
	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-cli-core/v2/utils/coreutils"
	"github.com/jfrog/jfrog-cli-core/v2/utils/ioutils"
	"github.com/jfrog/jfrog-client-go/utils/errorutils"
	"github.com/jfrog/jfrog-client-go/utils/io/fileutils"
	"github.com/jfrog/jfrog-client-go/utils/log"
	xrayUtils "github.com/jfrog/jfrog-client-go/xray/services/utils"
)

const (
	remoteDepTreePath       = "artifactory/oss-release-local"
	gradlew                 = "gradlew"
	gradleDepTreeJarFile    = "gradle-dep-tree.jar"
	gradleDepTreeInitFile   = "gradledeptree.init"
	gradleDepTreeOutputFile = "gradledeptree.out"
	gradleNoCacheFlag       = "-Dorg.gradle.configuration-cache=false"
	// Disable the Gradle build cache, a cache hit may skip the task action that writes the output file.
	gradleNoBuildCacheFlag  = "--no-build-cache"
	gradleDepTreeInitScript = `initscript {
	repositories { %s
		mavenCentral()
	}
	dependencies {
		classpath files('%s')
	}
}

apply plugin: com.jfrog.GradleDepTreeSettings

allprojects {
	repositories { %s
	}
	apply plugin: com.jfrog.GradleDepTree
}`
	artifactoryRepository = `
		maven {
			url "%s/%s"
			credentials {
				username = '%s'
				password = '%s'
			}
		}`
	// Used for anonymous access: no credentials block.
	// #nosec G101 -- Not credentials.
	artifactoryRepositoryWithoutCredentials = `
		maven {
			url "%s/%s"
		}`
)

//go:embed resources/gradle-dep-tree.jar
var gradleDepTreeJar []byte

type gradleDepTreeManager struct {
	DepTreeManager
	isCurationCmd           bool
	excludeTestDependencies bool
}

func buildGradleDependencyTree(params *DepTreeParams) (dependencyTree []*xrayUtils.GraphNode, uniqueDeps map[string]*xray.DepTreeNode, err error) {
	manager := &gradleDepTreeManager{
		DepTreeManager:          NewDepTreeManager(params),
		isCurationCmd:           params.IsCurationCmd,
		excludeTestDependencies: params.GradleExcludeTestDependencies,
	}
	outputFileContent, err := manager.runGradleDepTree()
	if err != nil {
		return
	}
	dependencyTree, uniqueDeps, err = getGraphFromDepTree(outputFileContent)
	return
}

func (gdt *gradleDepTreeManager) runGradleDepTree() (string, error) {
	// Create the script file in the repository
	depTreeDir, err := gdt.createDepTreeScriptAndGetDir()
	if err != nil {
		return "", err
	}
	defer func() {
		err = errors.Join(err, fileutils.RemoveTempDir(depTreeDir))
	}()

	if gdt.useWrapper {
		gdt.useWrapper, err = isGradleWrapperExist()
		if err != nil {
			return "", err
		}
	}

	output, err := gdt.execGradleDepTree(depTreeDir)
	if err != nil {
		return "", err
	}
	return string(output), nil
}

func (gdt *gradleDepTreeManager) createDepTreeScriptAndGetDir() (tmpDir string, err error) {
	tmpDir, err = fileutils.CreateTempDir()
	if err != nil {
		return
	}

	var releasesRepo string
	releasesRepo, gdt.depsRepo, err = getRemoteRepos(gdt.depsRepo, gdt.server, gdt.isCurationCmd)
	if err != nil {
		return
	}
	gradleDepTreeJarPath := filepath.Join(tmpDir, gradleDepTreeJarFile)
	if err = errorutils.CheckError(os.WriteFile(gradleDepTreeJarPath, gradleDepTreeJar, 0600)); err != nil {
		return
	}
	gradleDepTreeJarPath = ioutils.DoubleWinPathSeparator(gradleDepTreeJarPath)

	depTreeInitScript := fmt.Sprintf(gradleDepTreeInitScript, releasesRepo, gradleDepTreeJarPath, gdt.depsRepo)
	return tmpDir, errorutils.CheckError(os.WriteFile(filepath.Join(tmpDir, gradleDepTreeInitFile), []byte(depTreeInitScript), 0666))
}

// getRemoteRepos constructs the sections of Artifactory's remote repositories in the gradle-dep-tree init script.
// depsRemoteRepo - name of the remote repository that proxies the relevant registry, e.g. maven central.
// server - the Artifactory server details on which the repositories reside in.
// Returns the constructed sections.
func getRemoteRepos(depsRepo string, server *config.ServerDetails, isCurationCmd bool) (string, string, error) {
	constructedReleasesRepo, err := constructReleasesRemoteRepo(isCurationCmd)
	if err != nil {
		return "", "", err
	}
	if isCurationCmd && depsRepo != "" {
		depsRepo = path.Join("api/curation/audit", depsRepo)
	}
	constructedDepsRepo, err := getDepTreeArtifactoryRepository(depsRepo, server, isCurationCmd)
	if err != nil {
		return "", "", err
	}
	return constructedReleasesRepo, constructedDepsRepo, nil
}

func constructReleasesRemoteRepo(isCurationCmd bool) (string, error) {
	// Try to retrieve the serverID and remote repository that proxies https://releases.jfrog.io, from the environment variable
	serverId, repoName, err := coreutils.GetServerIdAndRepo(coreutils.ReleasesRemoteEnv)
	if err != nil || serverId == "" || repoName == "" {
		return "", err
	}
	releasesServer, err := config.GetSpecificConfig(serverId, false, true)
	if err != nil {
		return "", err
	}

	releasesPath := fmt.Sprintf("%s/%s", repoName, remoteDepTreePath)
	log.Debug("The `"+gradleDepTreeJarFile+"` will be resolved from", repoName)
	return getDepTreeArtifactoryRepository(releasesPath, releasesServer, isCurationCmd)
}

func (gdt *gradleDepTreeManager) execGradleDepTree(depTreeDir string) (outputFileContent []byte, err error) {

	gradleExecPath, err := build.GetGradleExecPath(gdt.useWrapper)
	if err != nil {
		err = errorutils.CheckError(err)
		return
	}
	outputFilePath := filepath.Join(depTreeDir, gradleDepTreeOutputFile)
	tasks := []string{
		"clean",
		"generateDepTrees", "-I", filepath.Join(depTreeDir, gradleDepTreeInitFile),
		"-q",
		gradleNoCacheFlag,
		gradleNoBuildCacheFlag,
		fmt.Sprintf("-Dcom.jfrog.depsTreeOutputFile=%s", outputFilePath),
		"-Dcom.jfrog.includeAllBuildFiles=true",
		fmt.Sprintf("-Dcom.jfrog.includeIncludedBuilds=%t", gdt.useIncludedBuilds),
	}
	if gdt.excludeTestDependencies {
		tasks = append(tasks, "-Dcom.jfrog.excludeConfigurationsPattern=(?i)test")
	}

	// Add curation audit mode for pass-through functionality if this is a curation command
	if gdt.isCurationCmd {
		tasks = append(tasks, "-Dcom.jfrog.curationAuditMode=true")
	}

	if output, err := buildGradleExecCommand(gradleExecPath, gdt.useWrapper, tasks).CombinedOutput(); err != nil {
		return nil, errorutils.CheckErrorf("error running gradle-dep-tree: %s\n%s", err.Error(), string(output))
	}
	return readAndRemoveDepTreeOutput(outputFilePath)
}

// readAndRemoveDepTreeOutput reads the summary file written by the gradle-dep-tree plugin and removes it.
func readAndRemoveDepTreeOutput(outputFilePath string) (outputFileContent []byte, err error) {
	outputFileContent, err = os.ReadFile(outputFilePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errorutils.CheckErrorf("gradle-dep-tree did not create the expected output file '%s' although Gradle completed successfully. "+
				"This usually means the 'generateDepTrees' task was skipped, restored from the Gradle build cache or considered up-to-date. "+
				"Try running the Gradle command with '--no-build-cache' or '--rerun-tasks', or disabling 'org.gradle.caching' (original error: %s)", outputFilePath, err.Error())
		}
		return nil, errorutils.CheckError(err)
	}
	return outputFileContent, errorutils.CheckError(os.Remove(outputFilePath))
}

func getDepTreeArtifactoryRepository(remoteRepo string, server *config.ServerDetails, isCurationCmd bool) (string, error) {
	if remoteRepo == "" || server.IsEmpty() {
		return "", nil
	}
	username, password, err := getArtifactoryAuthFromServer(server, isCurationCmd)
	if err != nil {
		return "", err
	}

	log.Debug("The project dependencies will be resolved from", server.ArtifactoryUrl, "from the", remoteRepo, "repository")
	if username == "" && password == "" {
		return fmt.Sprintf(artifactoryRepositoryWithoutCredentials,
			strings.TrimSuffix(server.ArtifactoryUrl, "/"),
			remoteRepo), nil
	}
	return fmt.Sprintf(artifactoryRepository,
		strings.TrimSuffix(server.ArtifactoryUrl, "/"),
		remoteRepo,
		username,
		password), nil
}

// Constructs the command to run gradlew/gradle with the given tasks.
// When using the Gradle wrapper on non-Windows systems, the wrapper script is invoked via 'sh' in order to avoid "permission denied" errors
func buildGradleExecCommand(gradleExecPath string, useWrapper bool, tasks []string) *exec.Cmd {
	var cmd *exec.Cmd
	if useWrapper && !coreutils.IsWindows() {
		cmd = exec.Command("sh", append([]string{gradleExecPath}, tasks...)...)
	} else {
		cmd = exec.Command(gradleExecPath, tasks...)
	}
	log.Info("Running gradle deps tree command:", cmd.Path, strings.Join(cmd.Args[1:], " "))
	return cmd
}

// This function assumes that the Gradle wrapper is in the root directory.
// The --project-dir option of Gradle won't work in this case.
func isGradleWrapperExist() (bool, error) {
	wrapperName := gradlew
	if coreutils.IsWindows() {
		wrapperName += ".bat"
	}
	return fileutils.IsFileExists(wrapperName, false)
}
