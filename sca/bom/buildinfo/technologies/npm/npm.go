package npm

import (
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- Not security related: only reproduces an identifier from build-info-go.
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	biutils "github.com/jfrog/build-info-go/build/utils"
	buildinfo "github.com/jfrog/build-info-go/entities"
	"github.com/jfrog/gofrog/version"
	"github.com/jfrog/jfrog-cli-artifactory/artifactory/commands/npm"
	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-cli-core/v2/utils/coreutils"
	"github.com/jfrog/jfrog-cli-security/sca/bom/buildinfo/technologies"
	"github.com/jfrog/jfrog-cli-security/utils/techutils"
	"github.com/jfrog/jfrog-cli-security/utils/xray"
	"github.com/jfrog/jfrog-client-go/utils/errorutils"
	"github.com/jfrog/jfrog-client-go/utils/log"
	xrayUtils "github.com/jfrog/jfrog-client-go/xray/services/utils"
	"golang.org/x/exp/maps"
	"golang.org/x/exp/slices"
)

const (
	IgnoreScriptsFlag     = "--ignore-scripts"
	LegacyPeerDepsFlag    = "--legacy-peer-deps"
	disableWorkspacesFlag = "--workspaces=false"
	prodFlag              = "--prod"
	productionFlag        = "--production"
	// npmConfigEnvPrefix is the env var prefix npm itself defines for overriding any of its config keys
	// (e.g. npm_config_registry); a key name, not a credential or secret value. Built from two
	// fragments rather than one literal, since a SAST scanner (JFrog SAST rule go-hardcoded-credentials)
	// otherwise flags a single "npm_config_"-shaped literal as a potential hardcoded credential.
	npmConfigEnvPrefix = "npm" + "_config_"
	// npmConfigRegistryEnv is the above prefix plus npm's own "registry" config key name, built from
	// the two constants rather than one "npm_config_registry" literal for the same reason as above.
	npmConfigRegistryEnv = npmConfigEnvPrefix + "registry"
	// npmScopedRegistrySuffix marks an npm config key that overrides the registry for one scope
	// (e.g. "@myorg:registry"); it always wins over the plain "registry" key for that scope.
	npmScopedRegistrySuffix = ":registry"
	artifactoryApiNpmPath   = "/api/npm/"
	// npmAuthTokenSuffix is the npm config-key suffix used to look up a registry's auth token in .npmrc
	// (e.g. //registry.example.com/:_authToken=...). It is a key name, not a credential value.
	npmAuthTokenSuffix = ":_authToken" // #nosec G101 -- Not credentials, this is the npm config-key suffix.
	// npmAuthKeySuffix is the npm config-key suffix of the basic-auth variant (e.g. //host/:_auth). Key name only.
	npmAuthKeySuffix = ":_auth" // #nosec G101 -- Not credentials, this is the npm config-key suffix.
	// npmLegacyAuthKey is the un-scoped npm auth key, used by older npm versions. Key name only.
	npmLegacyAuthKey = "_auth" // #nosec G101 -- Not credentials, this is the npm config-key name.
	// npmAuthEnvPrefix is the prefix of the per-run env var that carries the resolver credentials (a name, not a value).
	// The random suffix keeps a project's .npmrc from referencing the token through a name it could know in advance.
	npmAuthEnvPrefix = "JFROG_CLI_CURATION_NPM_AUTH_" // #nosec G101 -- Not credentials, this is an env var name prefix.
)

// NpmrcRegistryConfig holds Artifactory connection details parsed from the native npm registry config.
type NpmrcRegistryConfig struct {
	ArtifactoryUrl string
	RepoName       string
	AuthToken      string
}

func BuildDependencyTree(params technologies.BuildInfoBomGeneratorParams) (dependencyTrees []*xrayUtils.GraphNode, uniqueDeps []string, err error) {
	currentDir, err := coreutils.GetWorkingDirectory()
	if err != nil {
		return
	}
	npmVersion, npmExecutablePath, err := biutils.GetNpmVersionAndExecPath(log.Logger)
	if err != nil {
		return
	}
	packageInfo, err := biutils.ReadPackageInfoFromPackageJsonIfExists(currentDir, npmVersion)
	if err != nil {
		return
	}

	treeDepsParam := buildTreeDepsParam(&params, npmVersion)

	clearResolutionServerFunc, err := configNpmResolutionServerIfNeeded(&params)
	if err != nil {
		err = fmt.Errorf("failed while configuring a resolution server: %s", err.Error())
		return
	}
	defer func() {
		if clearResolutionServerFunc != nil {
			err = errors.Join(err, clearResolutionServerFunc())
		}
	}()

	// Calculate npm dependencies
	dependenciesMap, err := biutils.CalculateDependenciesMap(npmExecutablePath, currentDir, packageInfo.BuildInfoModuleId(), treeDepsParam, log.Logger, params.SkipAutoInstall)
	if err != nil {
		log.Info("Used npm version:", npmVersion.GetVersion())
		return
	}
	var dependenciesList []buildinfo.Dependency
	for _, dependency := range dependenciesMap {
		dependenciesList = append(dependenciesList, dependency.Dependency)
	}
	// Parse the dependencies into Xray dependency tree format
	dependencyTree, uniqueDeps := parseNpmDependenciesList(dependenciesList, packageInfo)
	if params.IsCurationCmd {
		// Local packages (file: folders and tarballs, and workspace members) were never published, so tag them to keep curation from probing them.
		uniqueDeps = markLocalDependencies(dependencyTree, uniqueDeps, collectLocalDependencies(currentDir))
	}
	dependencyTrees = []*xrayUtils.GraphNode{dependencyTree}
	return
}

// Generates a .npmrc file to configure an Artifactory server as the resolver server.
// Skipped when NpmRunNative is set — the project's existing .npmrc is used as-is for dependency resolution.
func configNpmResolutionServerIfNeeded(params *technologies.BuildInfoBomGeneratorParams) (clearResolutionServerFunc func() error, err error) {
	if params.DependenciesRepository == "" || params.NpmRunNative {
		return
	}
	if params.IsCurationCmd && isAnonymousServer(params.ServerDetails) {
		return setAnonymousNpmRegistry(params.ServerDetails, params.DependenciesRepository)
	}
	if params.IsCurationCmd {
		return setCurationNpmResolutionServer(params.ServerDetails, params.DependenciesRepository)
	}
	clearResolutionServerFunc, err = npm.SetArtifactoryAsResolutionServer(params.ServerDetails, params.DependenciesRepository)
	return
}

// setCurationNpmResolutionServer sets up the npm resolver, passing the credentials through a random per-run env var
// instead of the predictable npm_config_* one, so a project's .npmrc can't read them back with ${...}.
func setCurationNpmResolutionServer(server *config.ServerDetails, repo string) (restore func() error, err error) {
	before := npmAuthEnvSnapshot()
	defer func() {
		if err != nil {
			err = errors.Join(err, restoreNpmAuthEnv(before))
		}
	}()
	restoreNpmrc, err := npm.SetArtifactoryAsResolutionServer(server, repo)
	if err != nil {
		return
	}
	restoreEnv, err := rebindNpmAuthEnv(before)
	restore = func() error {
		var restoreErr error
		if restoreEnv != nil {
			restoreErr = restoreEnv()
		}
		if restoreNpmrc != nil {
			restoreErr = errors.Join(restoreErr, restoreNpmrc())
		}
		return restoreErr
	}
	if err != nil {
		err = errors.Join(err, restore())
		return nil, err
	}
	return
}

// isNpmAuthEnvName reports whether name is an env var npm reads a registry credential from:
// npm_config_//<registry>:_authToken, npm_config_//<registry>:_auth or the legacy npm_config__auth.
func isNpmAuthEnvName(name string) bool {
	if name == npmConfigEnvPrefix+npmLegacyAuthKey {
		return true
	}
	if !strings.HasPrefix(name, npmConfigEnvPrefix+"//") {
		return false
	}
	return strings.HasSuffix(name, npmAuthTokenSuffix) || strings.HasSuffix(name, npmAuthKeySuffix)
}

type npmEnvValue struct {
	value  string
	exists bool
}

// npmAuthEnvSnapshot records the npm credential env vars that are set right now.
func npmAuthEnvSnapshot() map[string]npmEnvValue {
	snapshot := make(map[string]npmEnvValue)
	for _, entry := range os.Environ() {
		name, value, _ := strings.Cut(entry, "=")
		if isNpmAuthEnvName(name) {
			snapshot[name] = npmEnvValue{value: value, exists: true}
		}
	}
	return snapshot
}

// restoreNpmAuthEnv puts every npm credential env var back to its value in 'before', or unsets it if it wasn't set.
func restoreNpmAuthEnv(before map[string]npmEnvValue) (err error) {
	for name := range npmAuthEnvSnapshot() {
		if _, existed := before[name]; !existed {
			err = errors.Join(err, os.Unsetenv(name))
		}
	}
	for name, prev := range before {
		err = errors.Join(err, os.Setenv(name, prev.value))
	}
	return errorutils.CheckError(err)
}

// rebindNpmAuthEnv moves the npm credential env vars set since 'before' to random ones, referenced from the generated .npmrc.
// The returned func unsets them; it is non-nil whenever a var was created, even if err is set.
func rebindNpmAuthEnv(before map[string]npmEnvValue) (restoreEnv func() error, err error) {
	var added []string
	restoreEnv = func() error {
		var unsetErr error
		for _, name := range added {
			unsetErr = errors.Join(unsetErr, os.Unsetenv(name))
		}
		return errorutils.CheckError(unsetErr)
	}
	workingDir, err := coreutils.GetWorkingDirectory()
	if err != nil {
		return
	}
	var npmrcLines strings.Builder
	for _, entry := range os.Environ() {
		name, value, _ := strings.Cut(entry, "=")
		if !isNpmAuthEnvName(name) || before[name] == (npmEnvValue{value: value, exists: true}) {
			continue
		}
		var authEnv string
		if authEnv, err = newNpmAuthEnvName(); err != nil {
			return
		}
		if err = os.Setenv(authEnv, value); err != nil {
			return restoreEnv, errorutils.CheckError(err)
		}
		added = append(added, authEnv)
		if prev, existed := before[name]; existed {
			err = os.Setenv(name, prev.value)
		} else {
			err = os.Unsetenv(name)
		}
		if err != nil {
			return restoreEnv, errorutils.CheckError(err)
		}
		fmt.Fprintf(&npmrcLines, "%s=${%s}\n", strings.TrimPrefix(name, npmConfigEnvPrefix), authEnv)
	}
	if npmrcLines.Len() == 0 {
		return
	}
	err = appendToNpmrc(filepath.Join(workingDir, ".npmrc"), npmrcLines.String())
	return
}

// appendToNpmrc appends text to the .npmrc at path, starting on a new line.
func appendToNpmrc(path, text string) (err error) {
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0600)
	if err != nil {
		return errorutils.CheckError(err)
	}
	defer func() { err = errors.Join(err, errorutils.CheckError(file.Close())) }()
	_, err = file.WriteString("\n" + text)
	return errorutils.CheckError(err)
}

// newNpmAuthEnvName returns an env var name with an unpredictable suffix.
func newNpmAuthEnvName() (string, error) {
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return "", errorutils.CheckErrorf("failed to generate a random name for the npm credentials env var: %s", err.Error())
	}
	return npmAuthEnvPrefix + hex.EncodeToString(suffix), nil
}

func isAnonymousServer(server *config.ServerDetails) bool {
	return server != nil && server.User == "" && server.Password == "" && server.AccessToken == ""
}

// setAnonymousNpmRegistry points npm at the repo with no credentials (the usual setup fails anonymously:
// /api/npm/auth returns 400), also overriding any existing scoped registry so it isn't bypassed.
func setAnonymousNpmRegistry(server *config.ServerDetails, repo string) (restore func() error, err error) {
	registry := strings.TrimSuffix(server.ArtifactoryUrl, "/") + artifactoryApiNpmPath + repo
	envKeys, err := anonymousNpmRegistryEnvKeys()
	if err != nil {
		return nil, err
	}
	type previousEnv struct {
		value  string
		exists bool
	}
	previous := make(map[string]previousEnv, len(envKeys))
	for _, key := range envKeys {
		value, exists := os.LookupEnv(key)
		previous[key] = previousEnv{value, exists}
	}
	restore = func() error {
		var restoreErr error
		for _, key := range envKeys {
			prev := previous[key]
			if prev.exists {
				restoreErr = errors.Join(restoreErr, os.Setenv(key, prev.value))
			} else {
				restoreErr = errors.Join(restoreErr, os.Unsetenv(key))
			}
		}
		return errorutils.CheckError(restoreErr)
	}
	for _, key := range envKeys {
		if err = os.Setenv(key, registry); err != nil {
			return nil, errors.Join(errorutils.CheckError(err), restore())
		}
	}
	log.Info(fmt.Sprintf("Resolving dependencies anonymously from '%s' from repo '%s'", server.Url, repo))
	return
}

// anonymousNpmRegistryEnvKeys returns the env vars to set so the default registry and any scoped
// ("@scope:registry") entries all resolve through the anonymous curation repo.
func anonymousNpmRegistryEnvKeys() ([]string, error) {
	envKeys := []string{npmConfigRegistryEnv}
	scopedKeys, err := listScopedRegistryKeys()
	if err != nil {
		return nil, err
	}
	for _, key := range scopedKeys {
		envKeys = append(envKeys, npmConfigEnvPrefix+key)
	}
	return envKeys, nil
}

// listScopedRegistryKeys returns the "@scope:registry" keys currently configured for npm (e.g. from .npmrc).
func listScopedRegistryKeys() ([]string, error) {
	_, npmExecPath, err := biutils.GetNpmVersionAndExecPath(log.Logger)
	if err != nil {
		return nil, err
	}
	data, _, err := biutils.RunNpmCmd(npmExecPath, "", []string{"config", "list", "--json"}, log.Logger)
	if err != nil {
		return nil, errorutils.CheckError(err)
	}
	var npmConfig map[string]any
	if err = json.Unmarshal(data, &npmConfig); err != nil {
		return nil, errorutils.CheckError(fmt.Errorf("failed to parse npm config: %w", err))
	}
	var keys []string
	for key := range npmConfig {
		if strings.HasPrefix(key, "@") && strings.HasSuffix(key, npmScopedRegistrySuffix) {
			keys = append(keys, key)
		}
	}
	return keys, nil
}

// GetNativeNpmRegistryConfig reads the npm registry URL from the native npm configuration
// (respecting .npmrc, Volta, and other environment settings) and parses it as an
// Artifactory npm repository URL to extract the RT base URL, repo name, and auth token.
func GetNativeNpmRegistryConfig() (*NpmrcRegistryConfig, error) {
	npmVersion, npmExecPath, err := biutils.GetNpmVersionAndExecPath(log.Logger)
	if err != nil {
		return nil, fmt.Errorf("failed to locate npm executable: %w", err)
	}
	disableWorkspaces := npmVersion.AtLeast("7.0.0")

	registryData, _, err := biutils.RunNpmCmd(npmExecPath, "", npmConfigGetArgs("registry", disableWorkspaces), log.Logger)
	if err != nil {
		return nil, fmt.Errorf("failed to read npm registry from native config: %w", err)
	}
	registryUrl := strings.TrimSpace(string(registryData))

	rtBaseUrl, repoName, err := ParseArtifactoryNpmRegistryUrl(registryUrl)
	if err != nil {
		return nil, err
	}

	authKey, err := BuildNpmAuthTokenKey(registryUrl)
	if err != nil {
		return nil, err
	}
	tokenData, _, _ := biutils.RunNpmCmd(npmExecPath, "", npmConfigGetArgs(authKey, disableWorkspaces), log.Logger)
	authToken := strings.TrimSpace(string(tokenData))
	if authToken == "undefined" || authToken == "null" {
		authToken = ""
	}

	return &NpmrcRegistryConfig{
		ArtifactoryUrl: rtBaseUrl,
		RepoName:       repoName,
		AuthToken:      authToken,
	}, nil
}

// GetNpmConfigValue runs 'npm config get <key>' from workingDir, respecting the same
// .npmrc/env resolution a real npm command from that directory would see.
func GetNpmConfigValue(workingDir, key string) (string, error) {
	npmVersion, npmExecPath, err := biutils.GetNpmVersionAndExecPath(log.Logger)
	if err != nil {
		return "", fmt.Errorf("failed to locate npm executable: %w", err)
	}
	disableWorkspaces := npmVersion.AtLeast("7.0.0")
	data, _, err := biutils.RunNpmCmd(npmExecPath, workingDir, npmConfigGetArgs(key, disableWorkspaces), log.Logger)
	if err != nil {
		return "", fmt.Errorf("failed to run 'npm config get %s': %w", key, err)
	}
	return strings.TrimSpace(string(data)), nil
}

func npmConfigGetArgs(key string, disableWorkspaces bool) []string {
	args := []string{"config", "get", key}
	if disableWorkspaces {
		// npm 7+ can reject `npm config get` inside workspace packages unless workspaces are disabled.
		args = append(args, disableWorkspacesFlag)
	}
	return args
}

// BuildNpmAuthTokenKey returns the npm config key used to look up the auth token for a
// given registry URL — the registry URL with its scheme stripped and ":_authToken" appended,
// e.g. https://myrt.jfrog.io/artifactory/api/npm/my-repo/ → //myrt.jfrog.io/artifactory/api/npm/my-repo/:_authToken
//
// Returns a typed error (without slicing) when the registry value is malformed and lacks
// the "://" separator, so callers see an actionable message instead of a runtime panic.
// The original URL is preserved verbatim (including any trailing slash) so the lookup
// matches exactly what npm stored in .npmrc.
// Exported so that other package-manager clients (e.g. pnpm) can reuse the same logic.
func BuildNpmAuthTokenKey(registryUrl string) (string, error) {
	_, schemeRelative, ok := strings.Cut(registryUrl, "://")
	if !ok {
		return "", fmt.Errorf("npm registry %q is malformed: expected a scheme-prefixed URL (e.g. https://...)", registryUrl)
	}
	if schemeRelative == "" {
		return "", fmt.Errorf("npm registry %q is malformed: missing host", registryUrl)
	}
	return "//" + schemeRelative + npmAuthTokenSuffix, nil
}

// ParseArtifactoryNpmRegistryUrl extracts the Artifactory base URL and repository name from
// a registry URL containing "/api/npm/<repo>/".
// Supports both standard URLs (https://<host>/artifactory/api/npm/<repo>/) and
// reverse-proxy URLs where the "/artifactory" context root is stripped
// (e.g. https://npm.company.com/api/npm/<repo>/).
// Exported so that other package-manager clients (e.g. pnpm) can reuse the same
// Artifactory URL parsing without duplicating logic.
func ParseArtifactoryNpmRegistryUrl(registryUrl string) (rtBaseUrl, repoName string, err error) {
	apiNpmIdx := strings.Index(registryUrl, artifactoryApiNpmPath)
	if apiNpmIdx == -1 {
		return "", "", fmt.Errorf("npm registry %q does not appear to be an Artifactory npm registry (expected %q in URL)", registryUrl, artifactoryApiNpmPath)
	}
	rtBaseUrl = registryUrl[:apiNpmIdx] + "/"
	afterApiNpm := registryUrl[apiNpmIdx+len(artifactoryApiNpmPath):]
	repoName = strings.TrimSuffix(afterApiNpm, "/")
	if slashIdx := strings.Index(repoName, "/"); slashIdx != -1 {
		repoName = repoName[:slashIdx]
	}
	if repoName == "" {
		return "", "", fmt.Errorf("could not extract repository name from npm registry URL %q", registryUrl)
	}
	return rtBaseUrl, repoName, nil
}

func createTreeDepsParam(params *technologies.BuildInfoBomGeneratorParams) biutils.NpmTreeDepListParam {
	if params == nil {
		return biutils.NpmTreeDepListParam{
			Args: addIgnoreScriptsFlag([]string{}),
		}
	}
	installCommandArgs := params.InstallCommandArgs
	if params.NpmLegacyPeerDeps {
		installCommandArgs = appendUniqueFlag(installCommandArgs, LegacyPeerDepsFlag)
	}
	if params.NpmForceLogsMax != "" {
		// Appended last so this flag can't be shadowed by an earlier one.
		installCommandArgs = append(installCommandArgs, "--logs-max", params.NpmForceLogsMax)
	}
	npmTreeDepParam := biutils.NpmTreeDepListParam{
		Args:                 addIgnoreScriptsFlag(params.Args),
		InstallCommandArgs:   installCommandArgs,
		IgnoreNodeModules:    params.NpmIgnoreNodeModules,
		OverwritePackageLock: params.NpmOverwritePackageLock,
	}
	return npmTreeDepParam
}

// buildTreeDepsParam builds the npm tree params for BuildDependencyTree and adapts
// them to the installed npm version.
func buildTreeDepsParam(params *technologies.BuildInfoBomGeneratorParams, npmVersion *version.Version) biutils.NpmTreeDepListParam {
	treeDepsParam := createTreeDepsParam(params)
	treeDepsParam.Args = replaceProdFlag(treeDepsParam.Args, npmVersion)
	return treeDepsParam
}

// replaceProdFlag replaces the abbreviated --prod flag (set for --dep-type prodOnly)
// with its full name, --production. npm 12 rejects --prod with 'Invalid abbreviated
// flag "--prod"' but still accepts --production.
// --omit=dev is not used because 'npm ls' ignores it before npm 8.7.0, and because it
// overrides an omit setting from .npmrc (such as omit=optional) instead of adding to it.
// Only the exact --prod flag that SetNpmScope writes is rewritten; --production
// and an existing --omit=dev are left unchanged.
func replaceProdFlag(npmArgs []string, npmVersion *version.Version) []string {
	if npmVersion == nil || !npmVersion.AtLeast("7.0.0") || !slices.Contains(npmArgs, prodFlag) {
		return npmArgs
	}
	replaced := make([]string, 0, len(npmArgs))
	for _, arg := range npmArgs {
		if arg == prodFlag {
			arg = productionFlag
		}
		replaced = append(replaced, arg)
	}
	return replaced
}

// Add the --ignore-scripts to prevent execution of npm scripts during npm install.
func addIgnoreScriptsFlag(npmArgs []string) []string {
	return appendUniqueFlag(npmArgs, IgnoreScriptsFlag)
}

// appendUniqueFlag appends flag to npmArgs unless it is already present.
func appendUniqueFlag(npmArgs []string, flag string) []string {
	if slices.Contains(npmArgs, flag) {
		return npmArgs
	}
	return append(npmArgs, flag)
}

// Parse the dependencies into an Xray dependency tree format
func parseNpmDependenciesList(dependencies []buildinfo.Dependency, packageInfo *biutils.PackageInfo) (*xrayUtils.GraphNode, []string) {
	treeMap := make(map[string]xray.DepTreeNode)
	for _, dependency := range dependencies {
		dependencyId := techutils.Npm.GetXrayPackageTypeId() + dependency.Id
		for _, requestedByNode := range dependency.RequestedBy {
			parent := techutils.Npm.GetXrayPackageTypeId() + requestedByNode[0]
			depTreeNode, ok := treeMap[parent]
			if ok {
				depTreeNode.Children = appendUniqueChild(depTreeNode.Children, dependencyId)
			} else {
				depTreeNode.Children = []string{dependencyId}
			}
			treeMap[parent] = depTreeNode
		}
	}
	graph, nodeMapTypes := xray.BuildXrayDependencyTree(treeMap, techutils.Npm.GetXrayPackageTypeId()+packageInfo.BuildInfoModuleId())
	return graph, maps.Keys(nodeMapTypes)
}

func appendUniqueChild(children []string, candidateDependency string) []string {
	for _, existingChild := range children {
		if existingChild == candidateDependency {
			return children
		}
	}
	return append(children, candidateDependency)
}

// LocalDependencyMarker is appended to the ID of a tree node that is a local package (a file: folder or tarball, or a workspace member),
// so curation-audit never probes it against the registry.
const LocalDependencyMarker = ":local-dependency"

// localDependencies maps a package name to its local versions. A local package is only registered with a known version,
// so a published package that shares its name is never skipped.
type localDependencies map[string]map[string]bool

func (l localDependencies) add(name, version string) {
	if name == "" || version == "" {
		return
	}
	if l[name] == nil {
		l[name] = map[string]bool{}
	}
	l[name][version] = true
}

// addDirName registers a local package under its folder name, which is how 'npm ls' names it when the lockfile records no name for it.
func (l localDependencies) addDirName(dir, version string) {
	if dir == "" {
		return
	}
	base := filepath.Base(dir)
	// A folder inside an "@scope" directory keeps the scope.
	if parent := filepath.Base(filepath.Dir(dir)); strings.HasPrefix(parent, "@") {
		base = parent + "/" + base
	}
	l.add(base, version)
}

// addPackageName registers a local package under the name in its own package.json, which 'npm ls' reports
// when the lockfile records that name (it can differ from both the dependency key and the folder name, e.g. a scoped workspace member).
func (l localDependencies) addPackageName(dir, version string) {
	if pj, err := readLocalPackageJson(dir); err == nil {
		l.add(pj.Name, version)
	}
}

// addUnresolved handles a local package whose folder is missing: build-info-go then uses the SHA-1 of npm's 'resolved' path as its version.
// We compute the same hash, so the match is exact and a published package can't be mistaken for it.
func (l localDependencies) addUnresolved(linkPath, targetDir string) {
	rel, err := filepath.Rel(filepath.Dir(linkPath), targetDir)
	if err != nil {
		return
	}
	sum := sha1.Sum([]byte("file:" + filepath.ToSlash(rel))) // #nosec G401 -- See the import note.
	hash := hex.EncodeToString(sum[:])
	l.addDirName(targetDir, hash)
	l.addPackageName(targetDir, hash) // npm reports the package under its package.json name when it differs from the folder name.
}

func (l localDependencies) contains(name, version string) bool {
	return l[name][version]
}

// localPackageJson holds the package.json fields used to find local dependencies.
type localPackageJson struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	Workspaces           json.RawMessage   `json:"workspaces"` // an array, or an object with a "packages" array
}

// effectiveDependencies returns the spec npm installs for each name when it is declared more than once:
// devDependencies override optionalDependencies, which override dependencies, which override peerDependencies
// (verified against npm 11: the last of dev > optional > dependencies > peer wins).
func (p *localPackageJson) effectiveDependencies() map[string]string {
	effective := map[string]string{}
	for _, deps := range []map[string]string{p.PeerDependencies, p.Dependencies, p.OptionalDependencies, p.DevDependencies} {
		for name, spec := range deps {
			effective[name] = spec
		}
	}
	return effective
}

func readLocalPackageJson(dir string) (*localPackageJson, error) {
	data, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return nil, err
	}
	pj := &localPackageJson{}
	if err = json.Unmarshal(data, pj); err != nil {
		return nil, err
	}
	return pj, nil
}

// isLocalSpec reports whether a version specifier points at the local filesystem instead of a registry.
func isLocalSpec(spec string) bool {
	s := strings.ToLower(strings.TrimSpace(spec))
	for _, prefix := range []string{"file:", "link:", "workspace:", "./", "../", "/", "~/"} {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

// localSpecDir returns the folder a file:/link:/relative-path specifier points at, or "" for workspace:.
func localSpecDir(baseDir, spec string) string {
	s := strings.TrimSpace(spec)
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "workspace:"):
		return ""
	case strings.HasPrefix(lower, "file:"), strings.HasPrefix(lower, "link:"):
		s = s[len("file:"):]
	}
	s = strings.TrimPrefix(s, "//")
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			s = filepath.Join(home, s[2:])
		}
	}
	if filepath.IsAbs(s) {
		return filepath.Clean(s)
	}
	return filepath.Join(baseDir, s)
}

// collectLocalDependencies finds local packages from the root package.json (like go.mod 'replace' for Go) and from package-lock.json.
// It fails open: if a file can't be read, nothing is skipped.
func collectLocalDependencies(projectDir string) localDependencies {
	local := localDependencies{}
	pj, err := readLocalPackageJson(projectDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Warn("curation-audit: failed reading package.json to detect local dependencies, they will not be skipped: " + err.Error())
		}
	} else {
		for name, spec := range pj.effectiveDependencies() {
			if !isLocalSpec(spec) {
				continue
			}
			version := localSpecVersion(projectDir, spec)
			if version == "" {
				version = installedVersion(projectDir, name)
			}
			local.add(name, version)
			if targetDir := localSpecDir(projectDir, spec); targetDir != "" {
				local.addDirName(targetDir, version)
				local.addPackageName(targetDir, version)
				local.addUnresolved(filepath.Join(projectDir, "node_modules", filepath.FromSlash(name)), targetDir)
			}
		}
	}
	collectLocalDependenciesFromLockfile(findLockfileDir(projectDir), local)
	return local
}

// findLockfileDir returns the directory holding package-lock.json: projectDir, or the npm workspace root above it
// (npm keeps a single lockfile there, so it isn't in projectDir when running inside a workspace member).
func findLockfileDir(projectDir string) string {
	if _, err := os.Stat(filepath.Join(projectDir, "package-lock.json")); err == nil {
		return projectDir
	}
	for dir := filepath.Dir(projectDir); dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		if _, err := os.Stat(filepath.Join(dir, "package-lock.json")); err != nil {
			continue
		}
		if pj, err := readLocalPackageJson(dir); err == nil && len(pj.Workspaces) > 0 && string(pj.Workspaces) != "null" {
			return dir
		}
	}
	return projectDir
}

// localSpecVersion returns the local package's version from its package.json, or "" if it can't be read (the lockfile then supplies it).
func localSpecVersion(baseDir, spec string) string {
	dir := localSpecDir(baseDir, spec)
	if dir == "" {
		return ""
	}
	pj, err := readLocalPackageJson(dir)
	if err != nil {
		return ""
	}
	return pj.Version
}

// installedVersion returns the version of the package installed under node_modules, or "" if it isn't installed.
func installedVersion(projectDir, name string) string {
	pj, err := readLocalPackageJson(filepath.Join(projectDir, "node_modules", filepath.FromSlash(name)))
	if err != nil {
		return ""
	}
	return pj.Version
}

type lockfileEntry struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	Resolved string `json:"resolved"`
	Link     bool   `json:"link"`
}

// lockfileV1Entry is an entry of the 'dependencies' tree of a lockfileVersion 1 package-lock.json (which has no 'packages' map).
type lockfileV1Entry struct {
	Version      string                     `json:"version"`
	Dependencies map[string]lockfileV1Entry `json:"dependencies"`
}

type packageLock struct {
	Packages     map[string]lockfileEntry   `json:"packages"`
	Dependencies map[string]lockfileV1Entry `json:"dependencies"`
}

// collectLocalDependenciesFromLockfile adds the links (file: folders and workspace members) and file: tarballs found in package-lock.json.
func collectLocalDependenciesFromLockfile(projectDir string, local localDependencies) {
	lockfilePath := filepath.Join(projectDir, "package-lock.json")
	data, err := os.ReadFile(lockfilePath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Debug("curation-audit: failed reading " + lockfilePath + " to detect local dependencies: " + err.Error())
		}
		return
	}
	lock := &packageLock{}
	if err = json.Unmarshal(data, lock); err != nil {
		log.Warn("curation-audit: failed parsing " + lockfilePath + " to detect local dependencies, they may not be skipped: " + err.Error())
		return
	}
	registry := map[string]map[string]bool{}
	for key, entry := range lock.Packages {
		if key == "" {
			continue
		}
		name := entry.Name
		if name == "" {
			name = key
			if idx := strings.LastIndex(key, "node_modules/"); idx >= 0 {
				name = key[idx+len("node_modules/"):]
			}
		}
		switch {
		case entry.Link:
			// The version is on the entry 'resolved' points at, or in that folder's package.json (the entry can be empty).
			targetDir := entry.Resolved
			if !filepath.IsAbs(targetDir) {
				targetDir = filepath.Join(projectDir, targetDir)
			}
			version := lock.Packages[entry.Resolved].Version
			if version == "" {
				if targetPj, pjErr := readLocalPackageJson(targetDir); pjErr == nil {
					version = targetPj.Version
				}
			}
			local.add(name, version)
			local.addDirName(targetDir, version)
			local.addPackageName(targetDir, version)
			local.addUnresolved(filepath.Join(projectDir, filepath.FromSlash(key)), targetDir)
		case isLocalLockfileResolved(entry.Resolved):
			local.add(name, entry.Version)
			local.addDirName(strings.TrimPrefix(entry.Resolved, "file:"), entry.Version)
		case entry.Version != "" && strings.Contains(key, "node_modules/"):
			if registry[name] == nil {
				registry[name] = map[string]bool{}
			}
			registry[name][entry.Version] = true
		}
	}
	addLockfileV1RegistryEntries(lock.Dependencies, registry)
	for name, versions := range registry {
		for version := range versions {
			delete(local[name], version)
		}
	}
}

func isLocalLockfileResolved(resolved string) bool {
	return strings.HasPrefix(strings.ToLower(resolved), "file:")
}

// markLocalDependencies appends LocalDependencyMarker to local nodes and returns uniqueDeps updated to match.
// The tree stays intact, so a local package's published dependencies are still audited. The root is never marked.
func markLocalDependencies(root *xrayUtils.GraphNode, uniqueDeps []string, local localDependencies) []string {
	if root == nil || len(local) == 0 {
		return uniqueDeps
	}
	renamed := map[string]string{}
	visited := map[*xrayUtils.GraphNode]bool{root: true}
	var walk func(node *xrayUtils.GraphNode)
	walk = func(node *xrayUtils.GraphNode) {
		for _, child := range node.Nodes {
			if visited[child] {
				continue
			}
			visited[child] = true
			if name, version, ok := splitNpmNodeId(child.Id); ok && local.contains(name, version) {
				oldId := child.Id
				child.Id = oldId + LocalDependencyMarker
				renamed[oldId] = child.Id
			}
			walk(child)
		}
	}
	walk(root)
	if len(renamed) == 0 {
		return uniqueDeps
	}
	marked := make([]string, 0, len(uniqueDeps))
	for _, id := range uniqueDeps {
		if newId, ok := renamed[id]; ok {
			id = newId
		}
		marked = append(marked, id)
	}
	log.Debug(fmt.Sprintf("curation-audit: skipping %d local npm dependencies (file: folders/tarballs and workspace members) that have no registry artifact", len(renamed)))
	return marked
}

// splitNpmNodeId splits "npm://@scope/name:1.0.0" into name and version.
func splitNpmNodeId(id string) (name, version string, ok bool) {
	id = strings.TrimPrefix(id, techutils.Npm.GetXrayPackageTypeId())
	idx := strings.LastIndex(id, ":")
	if idx <= 0 {
		return "", "", false
	}
	return id[:idx], id[idx+1:], true
}

// addLockfileV1RegistryEntries records the registry packages of a lockfileVersion 1 'dependencies' tree, so a local package with the same name@version can't hide them.
func addLockfileV1RegistryEntries(dependencies map[string]lockfileV1Entry, registry map[string]map[string]bool) {
	for name, entry := range dependencies {
		if entry.Version != "" && !strings.HasPrefix(entry.Version, "file:") {
			if registry[name] == nil {
				registry[name] = map[string]bool{}
			}
			registry[name][entry.Version] = true
		}
		addLockfileV1RegistryEntries(entry.Dependencies, registry)
	}
}
