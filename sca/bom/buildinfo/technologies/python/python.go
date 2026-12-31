package python

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"

	"net/http"
	"net/url"

	"github.com/BurntSushi/toml"
	"github.com/jfrog/gofrog/version"

	biutils "github.com/jfrog/build-info-go/utils"
	"github.com/jfrog/build-info-go/utils/pythonutils"
	"github.com/jfrog/gofrog/datastructures"
	artifactoryutils "github.com/jfrog/jfrog-cli-artifactory/artifactory/commands/python"
	rtUtils "github.com/jfrog/jfrog-cli-core/v2/artifactory/utils"
	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-cli-core/v2/utils/coreutils"
	"github.com/jfrog/jfrog-cli-security/sca/bom/buildinfo/technologies"
	"github.com/jfrog/jfrog-cli-security/utils"
	"github.com/jfrog/jfrog-cli-security/utils/techutils"
	"github.com/jfrog/jfrog-client-go/artifactory"
	"github.com/jfrog/jfrog-client-go/http/redirect"
	"github.com/jfrog/jfrog-client-go/utils/errorutils"
	"github.com/jfrog/jfrog-client-go/utils/io/fileutils"
	"github.com/jfrog/jfrog-client-go/utils/io/httputils"
	"github.com/jfrog/jfrog-client-go/utils/log"
	clientutils "github.com/jfrog/jfrog-client-go/xray/services/utils"

	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/spf13/viper"
	"github.com/subosito/gotenv"
	"golang.org/x/sync/errgroup"
	"gopkg.in/ini.v1"
)

const (
	PythonPackageTypeIdentifier = "pypi://"
	pythonReportFile            = "report.json"
	poetryLockFile              = "poetry.lock"

	CurationPipMinimumVersion = "23.0.0"
	// Oldest pip with --dry-run and --report; curation stops with an error below it.
	curationPipRequiredVersion   = "22.2.0"
	PoetryNoInteractionFlag      = "--no-interaction"
	pyprojectToml                = "pyproject.toml"
	CurationPoetryMinimumVersion = "1.2.0"
	CurationPipenvMinimumVersion = "2023.7.4"
	pipfileFile                  = "Pipfile"
	pipfileLockFile              = "Pipfile.lock"

	poetryDownloadUrlWorkers = 8
)

var (
	poetryLockFileEntry  = regexp.MustCompile(`\{[^}]*\bfile\s*=\s*"([^"]+)"`)
	simpleIndexHrefEntry = regexp.MustCompile(`<a\s+[^>]*href\s*=\s*"([^"]+)"`)
	// poetryVersionRegex matches the canonical "Poetry (version X.Y.Z)" line
	// emitted by `poetry --version`. Older Poetry releases (e.g. 1.2.x on macOS
	// with a legacy ~/Library/Application Support/pypoetry config dir) prepend
	// deprecation notices on stdout before this line, so we scan the full
	// output rather than assuming a single-line response.
	poetryVersionRegex = regexp.MustCompile(`Poetry \(?version\s+([^)\s]+)\)?`)

	// pipenvVersionRegex matches the date-based version emitted by `pipenv --version`,
	// e.g. "pipenv, version 2023.7.4" or "pipenv, version 2026.6.1".
	pipenvVersionRegex = regexp.MustCompile(`pipenv,\s+version\s+(\S+)`)

	// pipVersionRegex matches the "pip 23.0.1 from /path (python 3.11)" line of `pip --version`.
	pipVersionRegex = regexp.MustCompile(`(?m)^pip\s+(\S+)\s+from\s`)
)

// parsePoetryVersion extracts the semantic version (e.g. "1.2.2") from the
// raw stdout of `poetry --version`. Returns "" if no version line is found.
func parsePoetryVersion(out string) string {
	m := poetryVersionRegex.FindStringSubmatch(out)
	if len(m) < 2 {
		return ""
	}
	return strings.TrimSpace(m[1])
}

func BuildDependencyTree(params technologies.BuildInfoBomGeneratorParams, technology techutils.Technology) (dependencyTree []*clientutils.GraphNode, uniqueDeps []string, downloadUrls map[string]string, err error) {
	rootDetected, dependenciesGraph, directDependenciesList, pipUrls, errGetTree := getDependencies(params, technology)
	if errGetTree != nil {
		err = errGetTree
		return
	}
	downloadUrls = pipUrls
	directDependencies := []*clientutils.GraphNode{}
	uniqueDepsSet := datastructures.MakeSet[string]()
	for _, rootDep := range directDependenciesList {
		directDependency := &clientutils.GraphNode{
			Id:    PythonPackageTypeIdentifier + rootDep,
			Nodes: []*clientutils.GraphNode{},
		}
		populatePythonDependencyTree(directDependency, dependenciesGraph, uniqueDepsSet)
		directDependencies = append(directDependencies, directDependency)
	}
	dependencyTree = getRootNodes(directDependencies, rootDetected)
	uniqueDeps = uniqueDepsSet.ToSlice()
	return
}

func getRootNodes(directDependencies []*clientutils.GraphNode, rootDetected bool) (roots []*clientutils.GraphNode) {
	if !rootDetected {
		return []*clientutils.GraphNode{{
			Id:    "root",
			Nodes: directDependencies,
		}}
	}
	// root was detected. in Pip, the pip version is also detected as root component.
	// In this case, we need to append the pip node to the actual roots.
	roots = []*clientutils.GraphNode{}
	var pipNode *clientutils.GraphNode
	// Search if pip is one of the direct dependencies.
	for _, dep := range directDependencies {
		if strings.HasPrefix(dep.Id, PythonPackageTypeIdentifier+techutils.Pip.String()+":") {
			pipNode = dep
		} else {
			roots = append(roots, dep)
		}
	}
	if pipNode != nil {
		// Append pip node to actual roots.
		for _, root := range roots {
			root.Nodes = append(root.Nodes, pipNode)
		}
	}
	return
}

func getDependencies(params technologies.BuildInfoBomGeneratorParams, technology techutils.Technology) (rootDetected bool, dependenciesGraph map[string][]string, directDependencies []string, downloadUrls map[string]string, err error) {
	wd, err := os.Getwd()
	if errorutils.CheckError(err) != nil {
		return
	}

	// Create temp dir to run all work outside users working directory
	tempDirPath, err := fileutils.CreateTempDir()
	if err != nil {
		return
	}
	log.Debug(fmt.Sprintf("Python (%s): created temp working dir at %s", technology, tempDirPath))
	if cleanupTempDirOnInterrupt(technology, params.IsCurationCmd) {
		stopInterruptCleanup := cleanupOnInterrupt(technology, tempDirPath)
		defer stopInterruptCleanup()
	}

	err = os.Chdir(tempDirPath)
	if errorutils.CheckError(err) != nil {
		return
	}

	defer func() {
		err = errors.Join(
			err,
			errorutils.CheckError(os.Chdir(wd)),
			removePythonTempDir(tempDirPath),
		)
	}()

	// Exclude Visual Studio inner directory since it is not necessary for the scan process and may cause race condition.
	excludedNames := []string{technologies.DotVsRepoSuffix}
	if technology == techutils.Pipenv && params.IsCurationCmd {
		excludedNames = append(excludedNames, pipenvProjectVenvName)
		restorePython, pythonErr := keepPipenvUserPython(wd)
		if pythonErr != nil {
			err = pythonErr
			return
		}
		defer func() {
			err = errors.Join(err, restorePython())
		}()
	}
	err = biutils.CopyDir(wd, tempDirPath, true, excludedNames)
	if err != nil {
		return
	}

	pythonTool := pythonutils.PythonTool(technology)

	if shouldRunPythonInstall(params, technology) {
		var restoreEnv func() error
		rootDetected, restoreEnv, err = runPythonInstall(params, pythonTool)
		defer func() {
			err = errors.Join(err, restoreEnv())
		}()
		if err != nil {
			return
		}
	} else {
		log.Debug(fmt.Sprintf("JF_SKIP_AUTO_INSTALL was set to 'true' for %s. Skipping installation...\n"+
			"NOTE: in this case all dependencies must be manually pre-installed by the user", technology))
	}

	if technology == techutils.Pip && params.IsCurationCmd {
		var pipReport *pypiReport
		if pipReport, err = readPipReportIfExists(); err != nil {
			return
		}
		rootDetected, dependenciesGraph, directDependencies = buildPipDependencyGraphFromReport(pipReport, rootDetected)
		downloadUrls = getPipDownloadUrlsFromReport(pipReport)
		log.Debug(fmt.Sprintf("Pip: built the dependency graph from the pip report — %d packages, %d direct dependencies", len(dependenciesGraph), len(directDependencies)))
		return
	}

	localDependenciesPath, err := config.GetJfrogDependenciesPath()
	if err != nil {
		return
	}
	if technology == techutils.Pipenv && params.IsCurationCmd {
		// Nothing is installed, so build the tree from the dry run report.
		if dependenciesGraph, directDependencies, err = getPipenvCurationDependencies(); err != nil {
			return
		}
	} else {
		dependenciesGraph, directDependencies, err = pythonutils.GetPythonDependencies(pythonTool, tempDirPath, localDependenciesPath, log.GetLogger())
	}
	if err != nil {
		technologies.LogExecutableVersion("python")
		technologies.LogExecutableVersion(string(pythonTool))
	}
	if technology == techutils.Poetry {
		graphKeyByCanonicalName := make(map[string]string, len(dependenciesGraph))
		for k := range dependenciesGraph {
			if name, _, ok := strings.Cut(k, ":"); ok {
				graphKeyByCanonicalName[NormalizePypiName(name)] = k
			}
		}
		for i, d := range directDependencies {
			name, _, _ := strings.Cut(d, ":")
			if key, ok := graphKeyByCanonicalName[NormalizePypiName(name)]; ok {
				directDependencies[i] = key
			}
		}
	}
	if !params.IsCurationCmd {
		return
	}
	switch technology {
	case techutils.Poetry:
		downloadUrls, err = buildPoetryDownloadUrlsMap(params.ServerDetails, params.DependenciesRepository)
		log.Debug(fmt.Sprintf("Poetry: curation download-URL map built — %d packages resolved", len(downloadUrls)))
	case techutils.Pipenv:
		downloadUrls, err = buildPipenvDownloadUrlsMap(params.ServerDetails, params.DependenciesRepository)
		log.Debug(fmt.Sprintf("Pipenv: curation download-URL map built — %d packages resolved", len(downloadUrls)))
	}
	return
}

// removePythonTempDir removes jf's temp dir. If that fails, it makes the dir writable and retries,
// as virtualenv's app-data (used when 'python -m venv' fails) has read-only folders.
func removePythonTempDir(dir string) error {
	if err := fileutils.RemoveTempDir(dir); err == nil {
		return nil
	}
	makeTreeWritable(dir)
	return fileutils.RemoveTempDir(dir)
}

// makeTreeWritable gives the owner write access to dir and everything in it.
// os.Root keeps every change inside dir, also if an entry is replaced by a symlink during the walk.
func makeTreeWritable(dir string) {
	root, err := os.OpenRoot(dir) // #nosec G703 -- dir is the temp folder jf created, not user input
	if err != nil {
		return
	}
	defer func() { _ = root.Close() }()
	// Entries that can't be read are skipped: the removal that follows reports them.
	_ = fs.WalkDir(root.FS(), ".", func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr == nil && entry.Type()&fs.ModeSymlink == 0 {
			if info, infoErr := entry.Info(); infoErr == nil && info.Mode().Perm()&0o200 == 0 {
				_ = root.Chmod(path, info.Mode().Perm()|0o200) // #nosec G302 -- adds owner write to jf's own temp files so they can be removed
			}
		}
		return nil
	})
}

// cleanupTempDirOnInterrupt tells if the temp dir (project copy, venv, pip temp files) is removed on Ctrl+C or SIGTERM.
func cleanupTempDirOnInterrupt(technology techutils.Technology, isCurationCmd bool) bool {
	return isCurationCmd && (technology == techutils.Poetry || technology == techutils.Pip || technology == techutils.Pipenv)
}

func shouldRunPythonInstall(params technologies.BuildInfoBomGeneratorParams, technology techutils.Technology) bool {
	return !params.SkipAutoInstall || (technology == techutils.Pipenv && params.IsCurationCmd)
}

func readPipReportIfExists() (pipReport *pypiReport, err error) {
	if exist, existErr := fileutils.IsFileExists(pythonReportFile, false); existErr != nil {
		err = existErr
		return
	} else if !exist {
		err = errors.New("process failed, report file wasn't found, cant processed with curation command")
		return
	}

	var reportBytes []byte
	if reportBytes, err = fileutils.ReadFile(pythonReportFile); err != nil {
		return
	}
	pipReport = &pypiReport{}
	if err = json.Unmarshal(reportBytes, pipReport); err != nil {
		return
	}
	return
}

// pip curation builds the dependency graph from pip's report.json instead of an installed venv.
// Each package's Requires-Dist is filtered by its markers (e.g. python_version, extras).

type pypiReport struct {
	Install     []pypiReportInfo  `json:"install"`
	Environment map[string]string `json:"environment"`
}

type pypiReportInfo struct {
	DownloadInfo    pypiDownloadInfo `json:"download_info"`
	MetaData        pypiMetaData     `json:"metadata"`
	Requested       bool             `json:"requested"`
	RequestedExtras []string         `json:"requested_extras"`
}

type pypiDownloadInfo struct {
	Url     string    `json:"url"`
	DirInfo *struct{} `json:"dir_info"`
}

type pypiMetaData struct {
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	RequiresDist []string `json:"requires_dist"`
}

// graphKey returns "name:version", with the name formatted like pipdeptree does (e.g. 'typing-extensions').
func (info pypiReportInfo) graphKey() string {
	return strings.ToLower(pkgResourcesUnsafeNameChars.ReplaceAllString(info.MetaData.Name, "-")) + ":" + info.MetaData.Version
}

var pkgResourcesUnsafeNameChars = regexp.MustCompile(`[^A-Za-z0-9.]+`)

// keepOnlyTopLevelRequested drops a requested package that another resolved package requires, as pipdeptree did,
// so a 'pip freeze' requirements file keeps its transitive packages under their parents.
// Falls back to all requested packages when none is top-level.
func keepOnlyTopLevelRequested(requested []string, graph map[string][]string) []string {
	required := map[string]bool{}
	for parent, children := range graph {
		for _, child := range children {
			if child != parent {
				required[child] = true
			}
		}
	}
	var topLevel []string
	for _, key := range requested {
		if !required[key] {
			topLevel = append(topLevel, key)
		}
	}
	if len(topLevel) == 0 {
		return requested
	}
	return topLevel
}

// buildPipDependencyGraphFromReport returns the dependency graph and the direct dependencies from the pip report.
// For 'pip install .' (installedProject) the local project is the single root.
func buildPipDependencyGraphFromReport(report *pypiReport, installedProject bool) (rootDetected bool, dependenciesGraph map[string][]string, directDependencies []string) {
	dependenciesGraph = map[string][]string{}
	byCanonicalName := map[string]pypiReportInfo{}
	var ordered []pypiReportInfo
	for _, info := range report.Install {
		if info.MetaData.Name == "" {
			continue
		}
		byCanonicalName[NormalizePypiName(info.MetaData.Name)] = info
		ordered = append(ordered, info)
	}

	activeExtras := map[string]map[string]bool{}
	addExtras := func(canonicalName string, extras []string) (changed bool) {
		if activeExtras[canonicalName] == nil {
			activeExtras[canonicalName] = map[string]bool{"": true}
			changed = true
		}
		for _, extra := range extras {
			extra = NormalizePypiName(extra)
			if !activeExtras[canonicalName][extra] {
				activeExtras[canonicalName][extra] = true
				changed = true
			}
		}
		return
	}
	for _, info := range ordered {
		addExtras(NormalizePypiName(info.MetaData.Name), info.RequestedExtras)
	}

	edges := map[string][]string{}
	for changed := true; changed; {
		changed = false
		edges = map[string][]string{}
		for _, info := range ordered {
			parentName := NormalizePypiName(info.MetaData.Name)
			for _, rawRequirement := range info.MetaData.RequiresDist {
				requirement, err := parsePipRequirement(rawRequirement)
				if err != nil {
					log.Debug(fmt.Sprintf("Skipping requirement %q of %s: %s", rawRequirement, info.graphKey(), err.Error()))
					continue
				}
				child, resolved := byCanonicalName[requirement.canonicalName]
				if !resolved || !requirement.appliesTo(report.Environment, activeExtras[parentName]) {
					continue
				}
				childKey := child.graphKey()
				if childKey != info.graphKey() && !slices.Contains(edges[info.graphKey()], childKey) {
					edges[info.graphKey()] = append(edges[info.graphKey()], childKey)
				}
				if addExtras(requirement.canonicalName, requirement.extras) {
					changed = true
				}
			}
		}
	}
	for _, info := range ordered {
		dependenciesGraph[info.graphKey()] = edges[info.graphKey()]
	}

	for _, info := range ordered {
		if !info.Requested {
			continue
		}
		if installedProject && info.DownloadInfo.DirInfo != nil {
			rootDetected = true
			directDependencies = []string{info.graphKey()}
			break
		}
		directDependencies = append(directDependencies, info.graphKey())
	}
	if !rootDetected {
		directDependencies = keepOnlyTopLevelRequested(directDependencies, dependenciesGraph)
	}

	// Every resolved package must be audited, so an unreachable one is added as a direct dependency.
	reachable := map[string]bool{}
	var visit func(string)
	visit = func(key string) {
		if reachable[key] {
			return
		}
		reachable[key] = true
		for _, child := range dependenciesGraph[key] {
			visit(child)
		}
	}
	for _, direct := range directDependencies {
		visit(direct)
	}
	for _, info := range ordered {
		if !reachable[info.graphKey()] {
			log.Debug(fmt.Sprintf("Package %s from the pip report is not reachable from the direct dependencies, adding it as a direct dependency", info.graphKey()))
			if rootDetected {
				dependenciesGraph[directDependencies[0]] = append(dependenciesGraph[directDependencies[0]], info.graphKey())
			} else {
				directDependencies = append(directDependencies, info.graphKey())
			}
			visit(info.graphKey())
		}
	}
	return
}

func getPipDownloadUrlsFromReport(report *pypiReport) map[string]string {
	pipUrls := map[string]string{}
	for _, dep := range report.Install {
		if dep.MetaData.Name != "" {
			pipUrls[PythonPackageTypeIdentifier+dep.graphKey()] = strings.Replace(dep.DownloadInfo.Url, "api/curation/audit/", "", 1)
		}
	}
	return pipUrls
}

var requirementNameRegex = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[([^\]]*)\])?`)

type pipRequirement struct {
	canonicalName string
	extras        []string
	marker        string
}

func parsePipRequirement(raw string) (pipRequirement, error) {
	spec, marker, _ := strings.Cut(raw, ";")
	match := requirementNameRegex.FindStringSubmatch(spec)
	if match == nil {
		return pipRequirement{}, fmt.Errorf("couldn't parse the package name")
	}
	requirement := pipRequirement{canonicalName: NormalizePypiName(match[1]), marker: strings.TrimSpace(marker)}
	for _, extra := range strings.Split(match[2], ",") {
		if extra = strings.TrimSpace(extra); extra != "" {
			requirement.extras = append(requirement.extras, extra)
		}
	}
	return requirement, nil
}

// appliesTo reports whether the requirement's marker matches the environment and the parent's extras.
// A marker that can't be evaluated counts as a match.
func (r pipRequirement) appliesTo(environment map[string]string, parentExtras map[string]bool) bool {
	if r.marker == "" {
		return true
	}
	extras := []string{""}
	for extra := range parentExtras {
		if extra != "" {
			extras = append(extras, extra)
		}
	}
	for _, extra := range extras {
		result, err := evaluateMarker(r.marker, environment, extra)
		if err != nil {
			log.Debug(fmt.Sprintf("Couldn't evaluate marker %q, assuming it applies: %s", r.marker, err.Error()))
			return true
		}
		if result {
			return true
		}
	}
	return false
}

type markerToken struct {
	kind  string
	value string
}

func tokenizeMarker(marker string) ([]markerToken, error) {
	var tokens []markerToken
	for i := 0; i < len(marker); {
		c := marker[i]
		switch {
		case c == ' ' || c == '\t':
			i++
		case c == '(' || c == ')':
			tokens = append(tokens, markerToken{kind: string(c)})
			i++
		case c == '"' || c == '\'':
			end := strings.IndexByte(marker[i+1:], c)
			if end < 0 {
				return nil, fmt.Errorf("unterminated string")
			}
			tokens = append(tokens, markerToken{kind: "str", value: marker[i+1 : i+1+end]})
			i += end + 2
		case strings.ContainsRune("=!<>~", rune(c)):
			j := i
			for j < len(marker) && strings.ContainsRune("=!<>~", rune(marker[j])) {
				j++
			}
			tokens = append(tokens, markerToken{kind: "op", value: marker[i:j]})
			i = j
		default:
			j := i
			for j < len(marker) && (isMarkerIdentifierChar(marker[j])) {
				j++
			}
			if j == i {
				return nil, fmt.Errorf("unexpected character %q", c)
			}
			word := marker[i:j]
			i = j
			switch word {
			case "and", "or":
				tokens = append(tokens, markerToken{kind: word})
			case "in":
				tokens = append(tokens, markerToken{kind: "op", value: "in"})
			case "not":
				// Only valid as part of 'not in'.
				tokens = append(tokens, markerToken{kind: "op", value: "not in"})
				rest := strings.TrimLeft(marker[i:], " \t")
				if !strings.HasPrefix(rest, "in") {
					return nil, fmt.Errorf("expected 'in' after 'not'")
				}
				i = len(marker) - len(rest) + 2
			default:
				tokens = append(tokens, markerToken{kind: "var", value: word})
			}
		}
	}
	return tokens, nil
}

func isMarkerIdentifierChar(c byte) bool {
	return c == '_' || c == '.' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

type markerParser struct {
	tokens      []markerToken
	pos         int
	environment map[string]string
	extra       string
}

func evaluateMarker(marker string, environment map[string]string, extra string) (bool, error) {
	tokens, err := tokenizeMarker(marker)
	if err != nil {
		return false, err
	}
	parser := &markerParser{tokens: tokens, environment: environment, extra: extra}
	result, err := parser.parseOr()
	if err != nil {
		return false, err
	}
	if parser.pos != len(tokens) {
		return false, fmt.Errorf("unexpected token at position %d", parser.pos)
	}
	return result, nil
}

func (p *markerParser) peek() *markerToken {
	if p.pos < len(p.tokens) {
		return &p.tokens[p.pos]
	}
	return nil
}

func (p *markerParser) parseOr() (bool, error) {
	result, err := p.parseAnd()
	for err == nil && p.peek() != nil && p.peek().kind == "or" {
		p.pos++
		var right bool
		if right, err = p.parseAnd(); err == nil {
			result = result || right
		}
	}
	return result, err
}

func (p *markerParser) parseAnd() (bool, error) {
	result, err := p.parseAtom()
	for err == nil && p.peek() != nil && p.peek().kind == "and" {
		p.pos++
		var right bool
		if right, err = p.parseAtom(); err == nil {
			result = result && right
		}
	}
	return result, err
}

func (p *markerParser) parseAtom() (bool, error) {
	token := p.peek()
	if token == nil {
		return false, fmt.Errorf("unexpected end of marker")
	}
	if token.kind == "(" {
		p.pos++
		result, err := p.parseOr()
		if err != nil {
			return false, err
		}
		if closing := p.peek(); closing == nil || closing.kind != ")" {
			return false, fmt.Errorf("missing ')'")
		}
		p.pos++
		return result, nil
	}
	if p.pos+2 >= len(p.tokens) {
		return false, fmt.Errorf("incomplete expression")
	}
	left, op, right := p.tokens[p.pos], p.tokens[p.pos+1], p.tokens[p.pos+2]
	if op.kind != "op" {
		return false, fmt.Errorf("expected an operator, got %q", op.value)
	}
	p.pos += 3
	isExtra := (left.kind == "var" && left.value == "extra") || (right.kind == "var" && right.value == "extra")
	leftValue, err := p.resolveValue(left)
	if err != nil {
		return false, err
	}
	rightValue, err := p.resolveValue(right)
	if err != nil {
		return false, err
	}
	if isExtra {
		leftValue, rightValue = NormalizePypiName(leftValue), NormalizePypiName(rightValue)
	}
	return compareMarkerValues(leftValue, op.value, rightValue)
}

func (p *markerParser) resolveValue(token markerToken) (string, error) {
	switch token.kind {
	case "str":
		return token.value, nil
	case "var":
		if token.value == "extra" {
			return p.extra, nil
		}
		name := strings.ReplaceAll(token.value, ".", "_")
		if name == "python_implementation" {
			name = "platform_python_implementation"
		}
		value, ok := p.environment[name]
		if !ok {
			return "", fmt.Errorf("unknown marker variable %q", token.value)
		}
		return value, nil
	}
	return "", fmt.Errorf("unexpected token %q", token.value)
}

func compareMarkerValues(left, op, right string) (bool, error) {
	switch op {
	case "in":
		return strings.Contains(right, left), nil
	case "not in":
		return !strings.Contains(right, left), nil
	case "===":
		return left == right, nil
	}
	if leftVersion, ok := parsePep440Release(left); ok {
		if strings.HasSuffix(right, ".*") && (op == "==" || op == "!=") {
			prefix, prefixOk := parsePep440Release(strings.TrimSuffix(right, ".*"))
			if prefixOk {
				matches := len(leftVersion.release) >= len(prefix.release) && slices.Equal(leftVersion.release[:len(prefix.release)], prefix.release)
				return matches == (op == "=="), nil
			}
		}
		if rightVersion, ok := parsePep440Release(right); ok {
			cmp := leftVersion.compare(rightVersion)
			switch op {
			case "==":
				return cmp == 0, nil
			case "!=":
				return cmp != 0, nil
			case "<":
				return cmp < 0, nil
			case "<=":
				return cmp <= 0, nil
			case ">":
				return cmp > 0, nil
			case ">=":
				return cmp >= 0, nil
			case "~=":
				if len(rightVersion.release) < 2 {
					return false, fmt.Errorf("invalid compatible release %q", right)
				}
				prefix := rightVersion.release[:len(rightVersion.release)-1]
				return cmp >= 0 && len(leftVersion.release) >= len(prefix) && slices.Equal(leftVersion.release[:len(prefix)], prefix), nil
			}
		}
	}
	switch op {
	case "==":
		return left == right, nil
	case "!=":
		return left != right, nil
	case "<":
		return left < right, nil
	case "<=":
		return left <= right, nil
	case ">":
		return left > right, nil
	case ">=":
		return left >= right, nil
	}
	return false, fmt.Errorf("unsupported operator %q", op)
}

var (
	pep440ReleaseRegex = regexp.MustCompile(`^v?(\d+(?:\.\d+)*)(.*)$`)
	pep440SuffixRegex  = regexp.MustCompile(`^(a|b|c|rc|alpha|beta|pre|preview|dev|post|r|rev)\d*`)
)

type pep440Release struct {
	release      []int
	isPreRelease bool
}

func parsePep440Release(value string) (pep440Release, bool) {
	match := pep440ReleaseRegex.FindStringSubmatch(strings.TrimSpace(value))
	if match == nil {
		return pep440Release{}, false
	}
	var release []int
	for _, part := range strings.Split(match[1], ".") {
		number, err := strconv.Atoi(part)
		if err != nil {
			return pep440Release{}, false
		}
		release = append(release, number)
	}
	suffix := strings.ToLower(strings.TrimLeft(match[2], ".-_"))
	if suffix != "" && !pep440SuffixRegex.MatchString(suffix) {
		return pep440Release{}, false
	}
	isPostRelease := strings.HasPrefix(suffix, "post") || (strings.HasPrefix(suffix, "r") && !strings.HasPrefix(suffix, "rc"))
	return pep440Release{release: release, isPreRelease: suffix != "" && !isPostRelease}, true
}

func (v pep440Release) compare(other pep440Release) int {
	for i := 0; i < max(len(v.release), len(other.release)); i++ {
		a, b := 0, 0
		if i < len(v.release) {
			a = v.release[i]
		}
		if i < len(other.release) {
			b = other.release[i]
		}
		if a != b {
			if a < b {
				return -1
			}
			return 1
		}
	}
	switch {
	case v.isPreRelease && !other.isPreRelease:
		return -1
	case !v.isPreRelease && other.isPreRelease:
		return 1
	}
	return 0
}

type poetryLockPackage struct {
	Name    string
	Version string
	Files   []string
}

func buildPoetryDownloadUrlsMap(serverDetails *config.ServerDetails, repository string) (map[string]string, error) {
	if serverDetails == nil || serverDetails.GetArtifactoryUrl() == "" {
		return nil, errorutils.CheckErrorf("server details with Artifactory URL are required for poetry curation")
	}
	if repository == "" {
		return nil, errorutils.CheckErrorf("a poetry repository must be configured (add an Artifactory [[tool.poetry.source]] entry to pyproject.toml) for poetry curation")
	}
	packages, err := readPoetryLockIfExists()
	if err != nil {
		return nil, err
	}
	log.Debug(fmt.Sprintf("Poetry: parsed %d package entries from poetry.lock", len(packages)))
	rtAuth, err := serverDetails.CreateArtAuthConfig()
	if err != nil {
		return nil, err
	}
	rtManager, err := rtUtils.CreateServiceManager(serverDetails, 2, 0, false)
	if err != nil {
		return nil, err
	}
	httpClientDetails := rtAuth.CreateHttpClientDetails()
	artiUrl := strings.TrimSuffix(serverDetails.GetArtifactoryUrl(), "/")
	urls := map[string]string{}
	skipped := 0
	var mu sync.Mutex

	g := new(errgroup.Group)
	g.SetLimit(poetryDownloadUrlWorkers)
	for _, pkg := range packages {
		if pkg.Name == "" || pkg.Version == "" || len(pkg.Files) == 0 {
			skipped++
			continue
		}
		g.Go(func() error {
			return resolvePoetryPackageURL(rtManager, httpClientDetails, artiUrl, repository, pkg, urls, &mu)
		})
	}
	_ = g.Wait()

	expected := len(packages) - skipped
	resolved := len(urls)
	if resolved < expected {
		log.Warn(fmt.Sprintf(
			"Poetry: resolved download URLs for %d/%d packages — %d package(s) will not be HEAD-checked by curation. "+
				"Re-run with JFROG_CLI_LOG_LEVEL=DEBUG to see per-package resolution errors.",
			resolved, expected, expected-resolved))
	}
	log.Debug(fmt.Sprintf("Poetry: resolved %d download URLs (skipped %d entries with no files)", resolved, skipped))
	return urls, nil
}

func resolvePoetryPackageURL(rtManager artifactory.ArtifactoryServicesManager, httpClientDetails httputils.HttpClientDetails, artiUrl, repository string, pkg poetryLockPackage, urls map[string]string, mu *sync.Mutex) error {
	localDetails := httpClientDetails.Clone()
	downloadUrl, lookupErr := buildPoetryDownloadUrl(rtManager, localDetails, artiUrl, repository, pkg)
	if lookupErr != nil {
		log.Debug(fmt.Sprintf("Poetry: could not resolve download URL for %s:%s: %v", pkg.Name, pkg.Version, lookupErr))
		return nil
	}
	normalizedName := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(pkg.Name)), "-", "_")
	compId := PythonPackageTypeIdentifier + normalizedName + ":" + pkg.Version
	mu.Lock()
	urls[compId] = downloadUrl
	mu.Unlock()
	return nil
}

// buildPoetryDownloadUrl fetches the simple-index HTML for a package and returns
// the Artifactory download URL matching a filename in poetry.lock.
func buildPoetryDownloadUrl(rtManager artifactory.ArtifactoryServicesManager, clientDetails *httputils.HttpClientDetails, artiUrl, repository string, pkg poetryLockPackage) (string, error) {
	normalized := NormalizePypiName(pkg.Name)
	simpleIndexUrl := fmt.Sprintf("%s/api/pypi/%s/simple/%s/", artiUrl, repository, normalized)
	log.Debug(fmt.Sprintf("Poetry: GET simple-index %s (matching against %d filenames)", simpleIndexUrl, len(pkg.Files)))
	resp, body, _, err := rtManager.Client().SendGet(simpleIndexUrl, true, clientDetails)
	if err != nil {
		return "", err
	}
	if resp == nil || resp.StatusCode != http.StatusOK {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		return "", fmt.Errorf("simple-index GET returned status %d for %s", status, simpleIndexUrl)
	}

	href := pickPoetryHrefByFilename(body, pkg.Files)
	if href == "" {
		return "", fmt.Errorf("no matching href found in simple index for any of %v", pkg.Files)
	}
	base, err := url.Parse(simpleIndexUrl)
	if err != nil {
		return "", err
	}
	target, err := url.Parse(href)
	if err != nil {
		return "", err
	}
	absolute := base.ResolveReference(target).String()
	log.Debug(fmt.Sprintf("Poetry: resolved %s:%s -> %s", pkg.Name, pkg.Version, absolute))
	return absolute, nil
}

// pickPoetryHrefByFilename returns the first href whose filename (sans "#sha256=…" fragment)
// matches one of wantedFiles, or "" if none match.
func pickPoetryHrefByFilename(body []byte, wantedFiles []string) string {
	wanted := make(map[string]struct{}, len(wantedFiles))
	for _, f := range wantedFiles {
		wanted[f] = struct{}{}
	}
	hrefMatches := simpleIndexHrefEntry.FindAllStringSubmatch(string(body), -1)
	for _, m := range hrefMatches {
		candidate, _, _ := strings.Cut(m[1], "#")
		if _, ok := wanted[path.Base(candidate)]; ok {
			return candidate
		}
	}
	return ""
}

func NormalizePypiName(name string) string {
	name = strings.ToLower(name)
	var b strings.Builder
	prevSep := false
	for _, r := range name {
		if r == '-' || r == '_' || r == '.' {
			if !prevSep {
				b.WriteByte('-')
				prevSep = true
			}
			continue
		}
		b.WriteRune(r)
		prevSep = false
	}
	return b.String()
}

// pipfileLockEntry is one package entry in Pipfile.lock's "default" or "develop" section.
type pipfileLockEntry struct {
	Version  string   `json:"version"`
	Hashes   []string `json:"hashes"`
	Index    string   `json:"index"`
	File     string   `json:"file"`
	URL      string   `json:"url"`
	Path     string   `json:"path"`
	Editable bool     `json:"editable"`
	Git      string   `json:"git"`
	Hg       string   `json:"hg"`
	Svn      string   `json:"svn"`
	Bzr      string   `json:"bzr"`
	Unknown  []string `json:"-"`
}

func (e *pipfileLockEntry) UnmarshalJSON(data []byte) error {
	type lockEntryAlias pipfileLockEntry
	var decoded lockEntryAlias
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	known := map[string]struct{}{
		"version": {}, "hashes": {}, "index": {}, "file": {}, "url": {}, "path": {},
		"editable": {}, "git": {}, "hg": {}, "svn": {}, "bzr": {}, "ref": {},
		"subdirectory": {}, "markers": {}, "extras": {},
	}
	for field := range fields {
		if _, ok := known[field]; !ok {
			decoded.Unknown = append(decoded.Unknown, field)
		}
	}
	*e = pipfileLockEntry(decoded)
	return nil
}

// pipfileLockContent is the top-level structure of Pipfile.lock.
type pipfileLockContent struct {
	Default map[string]pipfileLockEntry `json:"default"`
	Develop map[string]pipfileLockEntry `json:"develop"`
}

// pipfileLockPackage holds the name, resolved version, and file hashes for one
// locked package, extracted from Pipfile.lock for use in the curation URL map.
type pipfileLockPackage struct {
	Name    string
	Version string   // bare version, e.g. "2.0.7" (== prefix stripped)
	Hashes  []string // e.g. ["sha256:abc123..."]
}

// buildPipenvDownloadUrlsMap reads Pipfile.lock, then resolves each package's
// download URL from the simple index so fetchNodeStatus can HEAD-probe for blocks.
func buildPipenvDownloadUrlsMap(serverDetails *config.ServerDetails, repository string) (map[string]string, error) {
	if serverDetails == nil || serverDetails.GetArtifactoryUrl() == "" {
		return nil, errorutils.CheckErrorf("server details with Artifactory URL are required for pipenv curation")
	}
	if repository == "" {
		return nil, errorutils.CheckErrorf("a pipenv Artifactory repository must be configured for curation")
	}
	packages, err := readPipfileLockPackages()
	if err != nil {
		return nil, err
	}
	log.Debug(fmt.Sprintf("Pipenv: parsed %d package entries from Pipfile.lock", len(packages)))
	rtAuth, err := serverDetails.CreateArtAuthConfig()
	if err != nil {
		return nil, err
	}
	rtManager, err := rtUtils.CreateServiceManager(serverDetails, 0, 0, false)
	if err != nil {
		return nil, err
	}
	httpClientDetails := rtAuth.CreateHttpClientDetails()
	artiUrl := strings.TrimSuffix(serverDetails.GetArtifactoryUrl(), "/")
	urls := map[string]string{}
	var mu sync.Mutex
	var lookupErrs []error

	g := new(errgroup.Group)
	g.SetLimit(poetryDownloadUrlWorkers)
	for _, pkg := range packages {
		g.Go(func() error {
			return resolvePipenvPackageURL(rtManager, httpClientDetails, artiUrl, repository, pkg, urls, &mu, &lookupErrs)
		})
	}
	_ = g.Wait() // failures are collected into lookupErrs, not returned here

	if len(lookupErrs) > 0 {
		// Unresolved packages are never HEAD-checked; fail loudly instead of a false-clean partial audit.
		return nil, errorutils.CheckErrorf(
			"pipenv: failed to resolve download URLs for %d of %d package(s) — curation cannot verify these packages: %s",
			len(lookupErrs), len(packages), errors.Join(lookupErrs...))
	}
	log.Debug(fmt.Sprintf("Pipenv: resolved %d download URLs", len(urls)))
	return urls, nil
}

func resolvePipenvPackageURL(rtManager artifactory.ArtifactoryServicesManager, httpClientDetails httputils.HttpClientDetails, artiUrl, repository string, pkg pipfileLockPackage, urls map[string]string, mu *sync.Mutex, lookupErrs *[]error) error {
	localDetails := httpClientDetails.Clone()
	downloadUrl, lookupErr := buildPipenvDownloadUrl(rtManager, localDetails, artiUrl, repository, pkg)
	if lookupErr != nil {
		mu.Lock()
		*lookupErrs = append(*lookupErrs, fmt.Errorf("%s:%s: %w", pkg.Name, pkg.Version, lookupErr))
		mu.Unlock()
		return nil
	}
	// PEP 503 normalization keeps the map key aligned with the hyphenated pipenv graph node IDs.
	normalizedName := NormalizePypiName(pkg.Name)
	compId := PythonPackageTypeIdentifier + normalizedName + ":" + pkg.Version
	mu.Lock()
	urls[compId] = downloadUrl
	mu.Unlock()
	return nil
}

// buildPipenvDownloadUrl fetches the regular (non-curation) simple-index page for
// a package and returns the absolute download URL whose sha256 fragment matches
// one of the hashes recorded in Pipfile.lock.
func buildPipenvDownloadUrl(rtManager artifactory.ArtifactoryServicesManager, clientDetails *httputils.HttpClientDetails, artiUrl, repository string, pkg pipfileLockPackage) (string, error) {
	normalized := NormalizePypiName(pkg.Name)
	repositoryURL := fmt.Sprintf("%s/api/pypi/%s/", artiUrl, repository)
	boundary, err := redirect.NewEndpointBoundary(repositoryURL)
	if err != nil {
		return "", err
	}
	simpleIndexUrl := repositoryURL + "simple/" + normalized + "/"
	log.Debug(fmt.Sprintf("Pipenv: GET simple-index %s (matching against %d hashes)", simpleIndexUrl, len(pkg.Hashes)))
	resp, body, err := redirect.SendWithBoundedRedirects(rtManager.Client(), http.MethodGet, simpleIndexUrl,
		clientDetails, boundary, redirect.MaxAuthenticatedRedirects)
	if err != nil {
		return "", err
	}
	if resp == nil || resp.StatusCode != http.StatusOK {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		return "", fmt.Errorf("simple-index GET returned status %d for %s", status, simpleIndexUrl)
	}

	// Pipfile.lock stores hashes as "sha256:abc123"; the simple-index URL fragment
	// uses "#sha256=abc123". Convert and build a lookup set.
	wantedFragments := make(map[string]struct{}, len(pkg.Hashes))
	for _, h := range pkg.Hashes {
		// "sha256:abc123" → "#sha256=abc123"
		wantedFragments["#"+strings.Replace(h, ":", "=", 1)] = struct{}{}
	}

	href := pickHrefByHashFragment(body, wantedFragments)
	if href == "" {
		return "", fmt.Errorf("no matching href found in simple index for %s (checked %d hashes)", pkg.Name, len(pkg.Hashes))
	}
	base, err := url.Parse(simpleIndexUrl)
	if err != nil {
		return "", err
	}
	ref, err := url.Parse(href)
	if err != nil {
		return "", err
	}
	absolute := base.ResolveReference(ref)
	if err := boundary.Validate(absolute.String()); err != nil {
		return "", fmt.Errorf("resolved href %q for %s escapes the configured Artifactory endpoint %q", href, pkg.Name, artiUrl)
	}
	// Strip the fragment — fetchNodeStatus only needs the bare download URL.
	absolute.Fragment = ""
	log.Debug(fmt.Sprintf("Pipenv: resolved %s:%s -> %s", pkg.Name, pkg.Version, absolute))
	return absolute.String(), nil
}

// pickHrefByHashFragment scans the simple-index body for an <a href> whose URL
// fragment (the "#sha256=..." part) matches one of the wanted fragments.
func pickHrefByHashFragment(body []byte, wantedFragments map[string]struct{}) string {
	hrefMatches := simpleIndexHrefEntry.FindAllStringSubmatch(string(body), -1)
	for _, m := range hrefMatches {
		href := m[1]
		if idx := strings.Index(href, "#"); idx >= 0 {
			if _, ok := wantedFragments[href[idx:]]; ok {
				return href
			}
		}
	}
	return ""
}

func readPipfileLockPackages() ([]pipfileLockPackage, error) {
	exists, err := fileutils.IsFileExists(pipfileLockFile, false)
	if err != nil {
		return nil, errorutils.CheckError(err)
	}
	if !exists {
		// 'pipenv lock' (run earlier in this flow) generates Pipfile.lock when
		// missing, so reaching this point means it unexpectedly failed to do so —
		// this is not something the user needs to fix manually.
		return nil, errorutils.CheckErrorf("pipenv: Pipfile.lock is unexpectedly missing after 'pipenv lock' completed successfully")
	}
	content, err := os.ReadFile(pipfileLockFile) // #nosec G304 -- temp-dir copy of the project's Pipfile.lock
	if err != nil {
		return nil, errorutils.CheckError(err)
	}
	log.Debug(fmt.Sprintf("Pipenv: reading Pipfile.lock (%d bytes)", len(content)))
	return parsePipfileLockPackages(content)
}

func parsePipfileLockPackages(content []byte) ([]pipfileLockPackage, error) {
	var lock pipfileLockContent
	if err := json.Unmarshal(content, &lock); err != nil {
		return nil, fmt.Errorf("failed to parse Pipfile.lock: %w", err)
	}
	if lock.Default == nil && lock.Develop == nil {
		return nil, errors.New("pipenv: Pipfile.lock has no default or develop dependency sections")
	}
	seen := map[string]pipfileLockPackage{}
	var packages []pipfileLockPackage

	addEntry := func(name string, entry pipfileLockEntry) error {
		if name == "" {
			return errors.New("pipenv: Pipfile.lock contains an entry with no package name")
		}
		if len(entry.Unknown) > 0 {
			return fmt.Errorf("pipenv: package %q has unknown lock fields %q", name, entry.Unknown)
		}
		vcsCount := 0
		for _, value := range []string{entry.Git, entry.Hg, entry.Svn, entry.Bzr} {
			if value != "" {
				vcsCount++
			}
		}
		directKinds := 0
		if entry.Path != "" {
			directKinds++
		}
		if entry.File != "" {
			directKinds++
		}
		if entry.URL != "" {
			directKinds++
		}
		if vcsCount > 0 {
			directKinds++
		}
		if vcsCount > 1 || directKinds > 1 || (directKinds > 0 && (entry.Version != "" || entry.Index != "")) {
			return fmt.Errorf("pipenv: package %q has conflicting provenance in Pipfile.lock", name)
		}
		if entry.File != "" || entry.URL != "" {
			return fmt.Errorf("pipenv: package %q uses an unsupported direct-file dependency", name)
		}
		if entry.Path != "" || vcsCount == 1 {
			return nil
		}
		if entry.Editable {
			return fmt.Errorf("pipenv: editable package %q has no recognized local path or VCS provenance", name)
		}
		if entry.Version == "" {
			return fmt.Errorf("pipenv: package %q has unknown provenance in Pipfile.lock", name)
		}
		if !strings.HasPrefix(entry.Version, "==") || len(entry.Version) == 2 {
			return fmt.Errorf("pipenv: registry package %q has unsupported locked version %q", name, entry.Version)
		}
		version := strings.TrimPrefix(entry.Version, "==")
		if len(entry.Hashes) == 0 {
			return fmt.Errorf("pipenv: registry package %q at version %q has no hashes in Pipfile.lock", name, version)
		}
		pkg := pipfileLockPackage{Name: name, Version: version, Hashes: entry.Hashes}
		key := NormalizePypiName(name)
		if existing, dup := seen[key]; dup {
			if existing.Version != pkg.Version || !sameStringSet(existing.Hashes, pkg.Hashes) {
				return fmt.Errorf("pipenv: package %q has conflicting locked entries", name)
			}
			return nil
		}
		seen[key] = pkg
		packages = append(packages, pkg)
		return nil
	}
	for name, entry := range lock.Default {
		if err := addEntry(name, entry); err != nil {
			return nil, err
		}
	}
	for name, entry := range lock.Develop {
		if err := addEntry(name, entry); err != nil {
			return nil, err
		}
	}
	return packages, nil
}

func sameStringSet(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	values := make(map[string]int, len(left))
	for _, value := range left {
		values[value]++
	}
	for _, value := range right {
		if values[value] == 0 {
			return false
		}
		values[value]--
	}
	return true
}

func readPoetryLockIfExists() ([]poetryLockPackage, error) {
	exists, err := fileutils.IsFileExists(poetryLockFile, false)
	if err != nil {
		return nil, errorutils.CheckError(err)
	}
	if !exists {
		return nil, errorutils.CheckErrorf("%s not found — run 'poetry lock' to generate it before running 'jf ca'", poetryLockFile)
	}
	content, err := os.ReadFile(poetryLockFile)
	if err != nil {
		return nil, errorutils.CheckError(err)
	}
	log.Debug(fmt.Sprintf("Poetry: reading %s (%d bytes)", poetryLockFile, len(content)))
	return parsePoetryLockPackages(content), nil
}

func parsePoetryLockPackages(content []byte) []poetryLockPackage {
	var packages []poetryLockPackage
	var current *poetryLockPackage
	nameToIdx := map[string]int{}
	inMetadataFiles := false
	currentMetaPkg := ""
	lockVersion := ""

	flush := func() {
		if current != nil {
			key := strings.ToLower(current.Name)
			if _, dup := nameToIdx[key]; dup {
				log.Warn(fmt.Sprintf("Poetry lock: duplicate package name %q — keeping first entry, skipping index update", current.Name))
			} else {
				nameToIdx[key] = len(packages)
			}
			packages = append(packages, *current)
			current = nil
		}
	}

	for _, raw := range strings.Split(string(content), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if line == "[[package]]" {
			flush()
			inMetadataFiles = false
			current = &poetryLockPackage{}
			continue
		}
		if lockVersion == "" && strings.HasPrefix(line, "lock-version") {
			if v, ok := parsePoetryScalar(line, "lock-version"); ok {
				lockVersion = v
			}
		}
		if strings.HasPrefix(line, "[") {
			flush()
			inMetadataFiles = line == "[metadata.files]"
			currentMetaPkg = ""
			continue
		}
		// lock v1.x: files live in [metadata.files] as  pkgname = [{file = "..."},]
		if inMetadataFiles {
			if key, value, ok := strings.Cut(line, "="); ok && strings.HasPrefix(strings.TrimSpace(value), "[") {
				currentMetaPkg = strings.ToLower(strings.Trim(strings.TrimSpace(key), `"`))
			} else if currentMetaPkg != "" {
				for _, m := range poetryLockFileEntry.FindAllStringSubmatch(line, -1) {
					if idx, ok := nameToIdx[currentMetaPkg]; ok {
						packages[idx].Files = append(packages[idx].Files, m[1])
					}
				}
			}
			continue
		}
		if current == nil {
			continue
		}
		if current.Name == "" && strings.HasPrefix(line, "name") {
			if v, ok := parsePoetryScalar(line, "name"); ok {
				current.Name = v
				continue
			}
		}
		if current.Version == "" && strings.HasPrefix(line, "version") {
			if v, ok := parsePoetryScalar(line, "version"); ok {
				current.Version = v
				continue
			}
		}
		for _, m := range poetryLockFileEntry.FindAllStringSubmatch(line, -1) {
			current.Files = append(current.Files, m[1])
		}
	}
	flush()
	log.Debug(fmt.Sprintf("Poetry lock: done — %d packages parsed, lock version: %s", len(packages), lockVersion))
	return packages
}

func parsePoetryScalar(line, key string) (string, bool) {
	rest := strings.TrimSpace(strings.TrimPrefix(line, key))
	if !strings.HasPrefix(rest, "=") {
		return "", false
	}
	rest = strings.TrimSpace(strings.TrimPrefix(rest, "="))
	if !strings.HasPrefix(rest, `"`) {
		return "", false
	}
	rest = rest[1:]
	end := strings.IndexByte(rest, '"')
	if end < 0 {
		return "", false
	}
	return rest[:end], true
}

func runPythonInstall(params technologies.BuildInfoBomGeneratorParams, tool pythonutils.PythonTool) (rootDetected bool, restoreEnv func() error, err error) {
	switch tool {
	case pythonutils.Pip:
		return installPipDeps(params)
	case pythonutils.Pipenv:
		return installPipenvDeps(params)
	case pythonutils.Poetry:
		return installPoetryDeps(params)
	}
	return
}

func installPoetryDeps(params technologies.BuildInfoBomGeneratorParams) (rootDetected bool, restoreEnv func() error, err error) {
	restoreEnv = func() error {
		return nil
	}
	technologies.LogExecutableVersion("poetry")

	var poetryMajor int
	seedCache := func() {}
	if params.IsCurationCmd {
		if poetryMajor, err = validateMinimumPoetryVersion(CurationPoetryMinimumVersion); err != nil {
			return false, restoreEnv, err
		}
		// Keep Poetry's cache writes out of the user's cache; fail closed if the isolated cache can't be set up.
		var restoreCache func() error
		var isolateErr error
		restoreCache, seedCache, isolateErr = isolatePoetryCache(poetryMajor >= poetryNoVirtualenvMinimumMajor)
		if isolateErr != nil {
			return false, restoreEnv, errorutils.CheckErrorf("failed to create the isolated Poetry cache: %s", isolateErr.Error())
		}
		restoreEnv = restoreCache
	}
	// jf ca: check lock staleness BEFORE changing the source URL.
	// Poetry 1.x stores the source URL in poetry.lock — swapping the URL first causes a
	// false stale result even when no dependencies changed.
	//   lockNeedsGenerate = true  → no lock file, generate fresh
	//   lockIsStale       = true  → lock exists but is out of sync with pyproject.toml
	lockNeedsGenerate, lockIsStale := false, false
	var lockCheckErr error
	if params.IsCurationCmd {
		lockExists, existErr := fileutils.IsFileExists(poetryLockFile, false)
		if existErr != nil {
			return false, restoreEnv, existErr
		}
		log.Debug(fmt.Sprintf("Poetry: poetry.lock exists in temp dir: %v", lockExists))
		if !lockExists {
			lockNeedsGenerate = true
		} else {
			// `poetry check --lock` exits 0 when lock matches pyproject.toml (Poetry 1.8+/2.x).
			// Older versions expose the same check via `poetry lock --check`.
			_, lockCheckErr = executeCommand("poetry", "check", "--lock")
			if lockCheckErr != nil && strings.Contains(lockCheckErr.Error(), "does not exist") {
				log.Debug("Poetry: 'poetry check --lock' not supported, falling back to 'poetry lock --check'")
				_, lockCheckErr = executeCommand("poetry", "lock", "--check")
			}
			lockIsStale = lockCheckErr != nil
			log.Debug(fmt.Sprintf("Poetry: stale check result: stale=%v", lockIsStale))
		}
	}

	if params.DependenciesRepository != "" {
		rtUrl, username, password, err := artifactoryutils.GetPypiRepoUrlWithCredentials(params.ServerDetails, params.DependenciesRepository, params.IsCurationCmd)
		if err != nil {
			return false, restoreEnv, err
		}
		baseUrl := rtUrl.Scheme + "://" + rtUrl.Host + rtUrl.Path
		if params.IsCurationCmd {
			// Overwrite [[tool.poetry.source]] in the temp pyproject.toml with the curation
			// pass-through URL.
			if err = setCurationSourceInPyproject(params.DependenciesRepository, baseUrl, poetryMajor); err != nil {
				return false, restoreEnv, err
			}
		}
		if password != "" {
			if params.IsCurationCmd {
				if _, err = executeCommand("poetry", "config", "--local", "repositories."+params.DependenciesRepository, baseUrl); err != nil {
					return false, restoreEnv, err
				}
				restoreCredentials, credErr := setEnvWithRestore(poetryHttpBasicEnv(params.DependenciesRepository, username, password))
				if credErr != nil {
					return false, restoreEnv, credErr
				}
				restoreCache := restoreEnv
				restoreEnv = func() error { return errors.Join(restoreCredentials(), restoreCache()) }
			} else {
				if err = artifactoryutils.ConfigPoetryRepo(baseUrl, username, password, params.DependenciesRepository); err != nil {
					return false, restoreEnv, err
				}
			}
		}
	}

	if params.IsCurationCmd {
		switch {
		case lockNeedsGenerate:
			// No lock file — generate fresh.
			seedCache()
			if _, lockErr := executeCommand("poetry", "lock", PoetryNoInteractionFlag); lockErr != nil {
				return false, restoreEnv, wrapPoetryCurationErr(lockErr)
			}
			log.Debug("Poetry: lock generated")
		case lockIsStale:
			// Lock exists but is out of sync — add new/changed deps without bumping locked versions.
			// `--no-update` is Poetry 1.x; Poetry 2.x removed the flag (its default is no-update).
			seedCache()
			_, lockErr := executeCommand("poetry", "lock", "--no-update", PoetryNoInteractionFlag)
			if lockErr != nil && strings.Contains(lockErr.Error(), "does not exist") {
				log.Debug("Poetry: '--no-update' not supported (Poetry 2.x), running 'poetry lock --no-interaction'")
				_, lockErr = executeCommand("poetry", "lock", PoetryNoInteractionFlag)
			}
			if lockErr != nil {
				return false, restoreEnv, wrapPoetryCurationErr(errors.Join(lockCheckErr, lockErr))
			}
			log.Debug("Poetry: lock updated")
		default:
			log.Debug("Poetry: poetry.lock is up to date — skipping lock")
		}
	} else {
		_, err = executeCommand("poetry", "install")
	}
	return false, restoreEnv, err
}

const (
	// poetryCacheDirEnv overrides Poetry's cache-dir setting.
	poetryCacheDirEnv = "POETRY_CACHE_DIR"
	// poetryVirtualenvsPathEnv overrides Poetry's virtualenvs.path, which may point outside the isolated cache.
	poetryVirtualenvsPathEnv = "POETRY_VIRTUALENVS_PATH"
	// poetryVirtualenvsCreateEnv stops `poetry lock` from creating a virtualenv, which also writes virtualenv's own cache outside Poetry's.
	poetryVirtualenvsCreateEnv = "POETRY_VIRTUALENVS_CREATE"
	// virtualenvAppDataEnv redirects virtualenv's app-data folder,
	// which Poetry versions that still create a virtualenv write to.
	virtualenvAppDataEnv     = "VIRTUALENV_OVERRIDE_APP_DATA"
	virtualenvAppDataDirName = "virtualenv-app-data"
	// poetryNoVirtualenvMinimumMajor is the first Poetry major that locks without a virtualenv on every Python version: Poetry 1.2 and 1.4
	// then inspect the system interpreter through distutils, which Python 3.12+ no longer has.
	poetryNoVirtualenvMinimumMajor = 2
	isolatedPoetryCacheDirName     = ".jf-poetry-cache"
	poetryVirtualenvsDirName       = "virtualenvs"
)

// poetryHttpCacheDirNames are Poetry's HTTP response caches ("_http" before Poetry 2.4, "_http_" from 2.4). They are keyed by the
// request URL, which differs for the curation source, so they can't be reused and are not copied.
var poetryHttpCacheDirNames = []string{"_http", "_http_"}

var (
	poetryCacheSeedSubDirs        = []string{filepath.Join("cache", "repositories")}
	poetryCacheSeedMaxBytes int64 = 1 << 30
	poetryCacheSeedMaxFiles       = 10000
)

var interruptReceived atomic.Bool

var (
	runningCommandsMu sync.Mutex
	runningCommands   = map[*os.Process]struct{}{}
)

// trackRunningCommand registers a started command so an interrupt can stop it; call the result when it ends.
// A command started after the interrupt is stopped at once.
func trackRunningCommand(process *os.Process) (untrack func()) {
	runningCommandsMu.Lock()
	defer runningCommandsMu.Unlock()
	if interruptReceived.Load() {
		_ = process.Kill()
	}
	runningCommands[process] = struct{}{}
	return func() {
		runningCommandsMu.Lock()
		defer runningCommandsMu.Unlock()
		delete(runningCommands, process)
	}
}

// killRunningCommands stops the commands that are running, so none of them recreates the folder that is being removed.
func killRunningCommands() {
	runningCommandsMu.Lock()
	defer runningCommandsMu.Unlock()
	for process := range runningCommands {
		_ = process.Kill()
	}
}

// isolatePoetryCache points Poetry to a cache inside the temp working dir, so it never writes to the user's cache.
// skipVirtualenv also stops `poetry lock` from creating a virtualenv; virtualenv's own cache is redirected either way. restore resets the environment and deletes the cache;
// seed copies the reusable part of the user's cache in, and is needed only before a `poetry lock` that resolves.
func isolatePoetryCache(skipVirtualenv bool) (restore func() error, seed func(), err error) {
	workingDir, err := os.Getwd()
	if err != nil {
		return nil, nil, errorutils.CheckError(err)
	}
	isolatedCacheDir := filepath.Join(workingDir, isolatedPoetryCacheDirName)
	if err = os.MkdirAll(isolatedCacheDir, 0o700); err != nil {
		return nil, nil, errorutils.CheckError(err)
	}

	userCacheDirValue, userCacheDirSet := os.LookupEnv(poetryCacheDirEnv)
	isolatedEnv := map[string]string{
		poetryCacheDirEnv:        isolatedCacheDir,
		poetryVirtualenvsPathEnv: filepath.Join(isolatedCacheDir, poetryVirtualenvsDirName),
		virtualenvAppDataEnv:     filepath.Join(isolatedCacheDir, virtualenvAppDataDirName),
	}
	if skipVirtualenv {
		isolatedEnv[poetryVirtualenvsCreateEnv] = "false" // lock only needs the lock file, never a virtualenv
	}
	restoreEnv, err := setEnvWithRestore(isolatedEnv)
	if err != nil {
		return nil, nil, errors.Join(err, os.RemoveAll(isolatedCacheDir))
	}
	log.Debug(fmt.Sprintf("Poetry: using an isolated cache at %s", isolatedCacheDir))

	var seedOnce sync.Once
	seed = func() {
		seedOnce.Do(func() {
			if interruptReceived.Load() {
				return
			}
			seedPoetryCache(getPoetryUserCacheDir(userCacheDirValue, userCacheDirSet, isolatedCacheDir), isolatedCacheDir)
		})
	}
	return func() error {
		// The temp dir removal that follows retries this; a failure here must not fail the audit.
		if removeErr := os.RemoveAll(isolatedCacheDir); removeErr != nil {
			log.Debug("Poetry: failed to remove the isolated cache:", removeErr.Error())
		}
		return restoreEnv()
	}, seed, nil
}

// poetryHttpBasicEnv returns the environment variables Poetry reads the credentials of the named source from.
func poetryHttpBasicEnv(sourceName, username, password string) map[string]string {
	prefix := "POETRY_HTTP_BASIC_" + strings.ToUpper(strings.ReplaceAll(sourceName, "-", "_"))
	return map[string]string{prefix + "_USERNAME": username, prefix + "_PASSWORD": password}
}

// cleanupOnInterrupt removes dir on Ctrl+C or SIGTERM, then lets the process terminate as usual. The returned stop function unregisters it.
func cleanupOnInterrupt(technology techutils.Technology, dir string) (stop func()) {
	signals := make(chan os.Signal, 1)
	done := make(chan struct{})
	var stopOnce sync.Once
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go watchInterrupt(technology, dir, signals, done, func() { signal.Stop(signals) }, terminateBySignal)
	return func() {
		stopOnce.Do(func() {
			signal.Stop(signals)
			close(done)
		})
	}
}

// watchInterrupt waits for a signal or done; on a signal it removes dir and calls terminate.
func watchInterrupt(technology techutils.Technology, dir string, signals <-chan os.Signal, done <-chan struct{}, stopNotify func(), terminate func(os.Signal)) {
	select {
	case sig := <-signals:
		stopNotify()
		interruptReceived.Store(true)
		log.Debug(fmt.Sprintf("%s: received %v, removing %s", technology.ToFormal(), sig, dir))
		killRunningCommands()
		removeDirAfterInterrupt(dir)
		terminate(sig)
		interruptReceived.Store(false)
	case <-done:
	}
}

// removeDirAfterInterrupt removes dir, retrying for up to 10s, as a copy, pip or Poetry may still be writing to it while stopping.
func removeDirAfterInterrupt(dir string) {
	if wd, err := os.Getwd(); err == nil && isSubPath(dir, wd) {
		_ = os.Chdir(filepath.Dir(dir))
	}
	for attempt := 0; attempt < 100; attempt++ {
		if err := os.RemoveAll(dir); err == nil { // #nosec G703 -- dir is the temp folder jf created, not user input
			if _, statErr := os.Stat(dir); os.IsNotExist(statErr) { // #nosec G703 -- same folder as above
				return
			}
		} else {
			makeTreeWritable(dir)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// interruptExitCode is the conventional exit status for a signal.
func interruptExitCode(sig os.Signal) int {
	switch sig {
	case os.Interrupt:
		return 130
	case syscall.SIGTERM:
		return 143
	}
	return 1
}

// terminateBySignal ends the process as if the signal was not handled, or exits with the conventional status if that is not possible.
func terminateBySignal(sig os.Signal) {
	signal.Reset(os.Interrupt, syscall.SIGTERM)
	if process, err := os.FindProcess(os.Getpid()); err == nil {
		if err = process.Signal(sig); err == nil {
			time.Sleep(2 * time.Second)
		}
	}
	os.Exit(interruptExitCode(sig))
}

// setEnvWithRestore sets the env vars and returns a function that restores their previous state; a failure midway rolls back.
func setEnvWithRestore(vars map[string]string) (restore func() error, err error) {
	type previousValue struct {
		value string
		found bool
	}
	previous := make(map[string]previousValue, len(vars))
	restore = func() (restoreErr error) {
		for name, prev := range previous {
			if prev.found {
				restoreErr = errors.Join(restoreErr, os.Setenv(name, prev.value))
			} else {
				restoreErr = errors.Join(restoreErr, os.Unsetenv(name))
			}
		}
		return
	}
	for name, value := range vars {
		prevValue, found := os.LookupEnv(name)
		previous[name] = previousValue{value: prevValue, found: found}
		if err = os.Setenv(name, value); err != nil {
			return nil, errors.Join(errorutils.CheckError(err), restore())
		}
	}
	return restore, nil
}

// getPoetryUserCacheDir returns the user's Poetry cache dir (`poetry config cache-dir`), or empty if unknown.
// The query runs with the user's own POETRY_CACHE_DIR (or none), as the isolated one would be reported back otherwise.
func getPoetryUserCacheDir(userValue string, userValueSet bool, isolatedCacheDir string) string {
	if userValueSet {
		_ = os.Setenv(poetryCacheDirEnv, userValue)
	} else {
		_ = os.Unsetenv(poetryCacheDirEnv)
	}
	defer func() { _ = os.Setenv(poetryCacheDirEnv, isolatedCacheDir) }()
	output, err := executeCommand("poetry", "config", "cache-dir")
	if err != nil {
		log.Debug("Poetry: failed to get the cache directory, the isolated cache will start empty:", err.Error())
		return ""
	}
	return parsePoetryCacheDir(output)
}

// parsePoetryCacheDir returns the last non-empty output line (older Poetry prints notices first) if it is an absolute path.
// A leading ~ is expanded, as Poetry prints it as it was configured and expands it itself when it uses the path.
func parsePoetryCacheDir(output string) string {
	lines := strings.Split(output, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		if line == "~" || strings.HasPrefix(line, "~/") || (runtime.GOOS == "windows" && strings.HasPrefix(line, `~\`)) {
			if home, err := os.UserHomeDir(); err == nil {
				line = filepath.Join(home, line[1:])
			}
		}
		if filepath.IsAbs(line) {
			return filepath.Clean(line)
		}
		return ""
	}
	return ""
}

// seedPoetryCache copies the reusable parts of the user's cache (read-only) into the isolated cache.
// Best effort: failures are logged, a partial copy is removed, and the run continues.
func seedPoetryCache(userCacheDir, isolatedCacheDir string) {
	if userCacheDir == "" {
		return
	}
	if isSubPath(userCacheDir, isolatedCacheDir) || isSubPath(isolatedCacheDir, userCacheDir) {
		log.Debug("Poetry: skipping cache seeding, the user cache and the isolated cache overlap")
		return
	}
	var sources []string
	var totalSize int64
	var totalFiles int
	for _, subDir := range poetryCacheSeedSubDirs {
		source := filepath.Join(userCacheDir, subDir)
		info, err := os.Lstat(source)
		if err != nil || !info.IsDir() {
			continue
		}
		size, files, err := dirStats(source)
		if err != nil {
			log.Debug(fmt.Sprintf("Poetry: skipping cache seeding, failed to inspect %s: %s", source, err.Error()))
			return
		}
		sources = append(sources, subDir)
		totalSize += size
		totalFiles += files
	}
	if len(sources) == 0 {
		return
	}
	if totalSize > poetryCacheSeedMaxBytes {
		log.Debug(fmt.Sprintf("Poetry: skipping cache seeding, the user cache (%d bytes) is larger than the limit (%d bytes)", totalSize, poetryCacheSeedMaxBytes))
		return
	}
	if totalFiles > poetryCacheSeedMaxFiles {
		log.Debug(fmt.Sprintf("Poetry: skipping cache seeding, the user cache has %d files, more than the limit (%d files)", totalFiles, poetryCacheSeedMaxFiles))
		return
	}
	for _, subDir := range sources {
		destination := filepath.Join(isolatedCacheDir, subDir)
		if err := copyPoetryCacheWithoutHttp(filepath.Join(userCacheDir, subDir), destination); err != nil {
			log.Debug(fmt.Sprintf("Poetry: failed to copy %s into the isolated cache, continuing without it: %s", subDir, err.Error()))
			if removeErr := os.RemoveAll(destination); removeErr != nil {
				log.Debug("Poetry: failed to remove a partially copied cache directory:", removeErr.Error())
			}
			continue
		}
		log.Debug(fmt.Sprintf("Poetry: seeded the isolated cache with %s", subDir))
	}
}

// copyPoetryCacheWithoutHttp copies each source folder of a Poetry repositories cache except its HTTP response cache.
// CopyDir applies its exclude list only at the top level of the copied folder, so it is called per source folder.
func copyPoetryCacheWithoutHttp(source, destination string) error {
	entries, err := os.ReadDir(source)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			if err = biutils.CopyDir(filepath.Join(source, entry.Name()), filepath.Join(destination, entry.Name()), true, poetryHttpCacheDirNames); err != nil {
				return err
			}
		}
	}
	return nil
}

// dirStats returns the total size and the number of regular files under dir that seeding copies (HTTP caches are skipped);
// a symlink is an error, as the copy would follow it.
func dirStats(dir string) (size int64, files int, err error) {
	err = filepath.WalkDir(dir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() && slices.Contains(poetryHttpCacheDirNames, entry.Name()) {
			return fs.SkipDir
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("found a symlink at %s", path)
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			return infoErr
		}
		size += info.Size()
		files++
		return nil
	})
	return
}

// isSubPath reports whether child is parent or located under it.
func isSubPath(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func wrapPoetryCurationErr(lockErr error) error {
	if lockErr == nil {
		return nil
	}
	if isCvsVersionFilteredOutput(lockErr.Error()) {
		return &CvsBlockedError{Packages: parseCvsFailedPackages(lockErr.Error()), Cause: lockErr}
	}
	if msgToUser := technologies.GetMsgToUserForCurationBlock(true, techutils.Poetry, lockErr.Error()); msgToUser != "" {
		return errors.Join(lockErr, errors.New(msgToUser))
	}
	return lockErr
}

// setCurationSourceInPyproject rewrites [[tool.poetry.source]] in the temp
// pyproject.toml so that every dependency resolves through the curation
// pass-through endpoint. The source NAME(s) from the user's original
// pyproject.toml are preserved; only the URL is overwritten.
//
// Why preserve the name: poetry.lock records every package against its
// source NAME (not URL). If we renamed the source here, an existing lock
// would suddenly reference a source that no longer exists, Poetry would
// abort the relock with "Repository '<old-name>' does not exist".
// Preserving the name keeps the lock valid and lets the normal post-lock
// pipeline (with HEAD probes against the wheel URLs) run as designed.
//
// If pyproject.toml has no [[tool.poetry.source]] at all, we fall back to
// adding a single entry named after the Artifactory repository so Poetry
// has somewhere to resolve from.
func setCurationSourceInPyproject(repoName, repoUrl string, majorVersion int) error {
	currentDir, err := os.Getwd()
	if err != nil {
		return errorutils.CheckError(err)
	}
	absPath := filepath.Join(currentDir, pyprojectToml)
	v := viper.New()
	v.SetConfigType("toml")
	v.SetConfigFile(absPath)
	if err = v.ReadInConfig(); err != nil {
		return errorutils.CheckErrorf("failed to read %s: %s", pyprojectToml, err)
	}

	names := extractPoetrySourceNames(v.Get("tool.poetry.source"))
	if len(names) == 0 {
		names = []string{repoName}
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return errorutils.CheckError(err)
	}
	var buf strings.Builder
	buf.WriteString(strings.TrimRight(stripPoetrySourceBlocks(string(raw)), "\n"))
	setDefault := majorVersion < 2
	for i, n := range names {
		buf.WriteString("\n\n[[tool.poetry.source]]\n")
		fmt.Fprintf(&buf, "name = %q\n", n)
		fmt.Fprintf(&buf, "url = %q\n", repoUrl)
		if setDefault && i == 0 {
			buf.WriteString("default = true\n")
		}
		log.Info(fmt.Sprintf("Configured tool.poetry.source name:%q url:%q for curation", n, repoUrl))
	}
	if err = os.WriteFile(absPath, []byte(buf.String()), 0600); err != nil {
		return errorutils.CheckErrorf("failed to write %s: %s", pyprojectToml, err)
	}
	return nil
}

func stripPoetrySourceBlocks(content string) string {
	lines := strings.Split(content, "\n")
	out := make([]string, 0, len(lines))
	inSourceBlock := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[[tool.poetry.source]]") {
			inSourceBlock = true
			continue
		}
		if inSourceBlock && strings.HasPrefix(trimmed, "[") {
			inSourceBlock = false
		}
		if !inSourceBlock {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// extractPoetrySourceNames returns the canonical list of source names from
// viper's view of `[[tool.poetry.source]]`. Entries without a name, or with
// duplicate names, are skipped. Returns nil when the key is missing or has
// an unexpected shape so callers can fall back to a default.
func extractPoetrySourceNames(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	names := make([]string, 0, len(arr))
	seen := map[string]struct{}{}
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		n, _ := m["name"].(string)
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if _, dup := seen[n]; dup {
			continue
		}
		seen[n] = struct{}{}
		names = append(names, n)
	}
	return names
}

// ParsePyprojectArtifactorySource scans the current directory's pyproject.toml for a
// [[tool.poetry.source]] entry whose url points at an Artifactory PyPI repository
// (e.g. https://<host>/artifactory/api/pypi/<repo>/simple), returning its server + repo
// name. Returns (nil, "", nil) when pyproject.toml is missing or has no such entry.
// Errors if more than one Artifactory-shaped entry is found (e.g. a stale entry left
// from a prior migration) — silently picking one could resolve against the wrong repo,
// so this is treated as ambiguous rather than resolved by declaration order.
func ParsePyprojectArtifactorySource() (serverDetails *config.ServerDetails, repoName string, err error) {
	exists, existErr := fileutils.IsFileExists(pyprojectToml, false)
	if existErr != nil {
		return nil, "", errorutils.CheckError(existErr)
	}
	if !exists {
		return nil, "", nil
	}
	v := viper.New()
	v.SetConfigType("toml")
	v.SetConfigFile(pyprojectToml)
	if readErr := v.ReadInConfig(); readErr != nil {
		return nil, "", errorutils.CheckErrorf("failed to read %s: %s", pyprojectToml, readErr)
	}
	arr, ok := v.Get("tool.poetry.source").([]any)
	if !ok {
		return nil, "", nil
	}
	type poetrySourceMatch struct {
		name string
		sd   *config.ServerDetails
		repo string
	}
	var matches []poetrySourceMatch
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		name, _ := m["name"].(string)
		rawURL, _ := m["url"].(string)
		if strings.TrimSpace(rawURL) == "" {
			continue
		}
		sd, repo := parseArtifactoryPypiURL(rawURL)
		if sd == nil {
			continue
		}
		if serverCredentialState(sd) == partialCredentials {
			return nil, "", fmt.Errorf("poetry: [[tool.poetry.source]] %q has incomplete URL credentials", name)
		}
		matches = append(matches, poetrySourceMatch{name: name, sd: sd, repo: repo})
	}
	if len(matches) == 0 {
		return nil, "", nil
	}
	if len(matches) > 1 {
		return nil, "", fmt.Errorf(
			"poetry: pyproject.toml declares multiple Artifactory [[tool.poetry.source]] entries (%q and %q) — "+
				"remove the stale one so curation-audit can resolve unambiguously",
			matches[0].name, matches[1].name)
	}
	return matches[0].sd, matches[0].repo, nil
}

func validateMinimumPoetryVersion(minVersion string) (int, error) {
	out, err := executeCommand("poetry", "--version")
	if err != nil {
		log.Debug(fmt.Sprintf("Poetry is not installed or not on PATH: %v", err))
		return 0, errorutils.CheckErrorf("JFrog CLI poetry curation requires Poetry %s or higher to be installed.", minVersion)
	}
	v := parsePoetryVersion(out)
	if v == "" {
		log.Debug(fmt.Sprintf("Could not parse Poetry version from output: %q", out))
		return 0, errorutils.CheckErrorf("Could not parse Poetry version from output %q — ensure Poetry %s or higher is installed correctly", out, minVersion)
	}
	log.Debug(fmt.Sprintf("Poetry version: %s", v))
	if !version.NewVersion(v).AtLeast(minVersion) {
		return 0, errorutils.CheckErrorf("JFrog CLI poetry curation requires Poetry %s or higher. The current version is: %s", minVersion, v)
	}
	dot := strings.IndexByte(v, '.')
	if dot < 0 {
		dot = len(v)
	}
	major, parseErr := strconv.Atoi(v[:dot])
	if parseErr != nil {
		return 0, errorutils.CheckErrorf("could not parse Poetry version from %q: %s", v, parseErr.Error())
	}
	return major, nil
}

// parsePipenvVersion extracts the version string from `pipenv --version` output.
// Pipenv emits "pipenv, version 2023.7.4" (date-based versioning).
// Returns "" if the version line is not found.
func parsePipenvVersion(out string) string {
	m := pipenvVersionRegex.FindStringSubmatch(out)
	if len(m) < 2 {
		return ""
	}
	return m[1]
}

// resolveExecutablePath resolves name to an absolute path via a single PATH lookup, so callers
// can reuse the same resolved path across multiple exec.Command invocations instead of passing
// the bare name repeatedly. Passing a bare name to exec.Command re-triggers Go's own PATH lookup
// on every call, which on Windows is resolved relative to the process's current working
// directory at the moment of that specific call (see the os/exec package docs on ErrDot); this
// makes bare-name lookups unreliable across callers that change the working directory between
// invocations (e.g. tests). Resolving once to an absolute path removes that dependency entirely,
// since an absolute path is never re-resolved via PATH.
func resolveExecutablePath(name string) (string, error) {
	path, err := exec.LookPath(name)
	if err != nil && !errors.Is(err, exec.ErrDot) {
		return "", err
	}
	return path, nil
}

// executePipenvVersionCheck runs "pipenv --version" and returns its combined output.
func executePipenvVersionCheck() (string, error) {
	pipenvPath, lookupErr := resolveExecutablePath("pipenv")
	if lookupErr != nil {
		return "", errorutils.CheckErrorf("could not resolve %q on PATH: %s", "pipenv", lookupErr.Error())
	}
	cmd := exec.Command(pipenvPath, "--version")
	maskedCmdString := coreutils.GetMaskedCommandString(cmd)
	log.Debug("Running", maskedCmdString)
	output, err := cmd.CombinedOutput()
	if err != nil {
		technologies.LogExecutableVersion("pipenv")
		return string(output), errorutils.CheckErrorf("%q command failed: %s - %s", maskedCmdString, err.Error(), output)
	}
	return string(output), nil
}

// validateMinimumPipenvVersion checks that the pipenv CLI on PATH meets CurationPipenvMinimumVersion.
func validateMinimumPipenvVersion() error {
	minVersion := CurationPipenvMinimumVersion
	out, err := executePipenvVersionCheck()
	if err != nil {
		log.Debug(fmt.Sprintf("pipenv is not installed or not on PATH: %v", err))
		return errorutils.CheckErrorf("JFrog CLI pipenv curation requires pipenv %s or higher to be installed.", minVersion)
	}
	v := parsePipenvVersion(out)
	if v == "" {
		log.Debug(fmt.Sprintf("Could not parse pipenv version from output: %q", out))
		return errorutils.CheckErrorf("Could not parse pipenv version from output %q — ensure pipenv %s or higher is installed correctly", out, minVersion)
	}
	log.Debug(fmt.Sprintf("pipenv version: %s", v))
	if !version.NewVersion(v).AtLeast(minVersion) {
		return errorutils.CheckErrorf("JFrog CLI pipenv curation requires pipenv %s or higher. The current version is: %s", minVersion, v)
	}
	return nil
}

var (
	pipfileEnvVarRegex        = regexp.MustCompile(`\$\{([A-Za-z0-9_]+)\}|\$([A-Za-z0-9_]+)`)
	pipfileWindowsExpandVars  = regexp.MustCompile(`\$\{([A-Za-z0-9_]+)\}|\$([A-Za-z0-9_]+)|%[0-9A-Fa-f]{2}|%([A-Za-z0-9_]+)%|%%`)
	pipfilePercentEncodedByte = regexp.MustCompile(`^%[0-9A-Fa-f]{2}$`)
)

type pipfileSource struct {
	Name      string `toml:"name"`
	URL       string `toml:"url"`
	VerifySSL *bool  `toml:"verify_ssl"`
}

type pipfileConfig struct {
	Sources     []pipfileSource `toml:"source"`
	Packages    map[string]any  `toml:"packages"`
	DevPackages map[string]any  `toml:"dev-packages"`
	Pipenv      struct {
		InstallSearchAllSources bool `toml:"install_search_all_sources"`
	} `toml:"pipenv"`
}

type pipfileSourceRecord struct {
	index      int
	name       string
	rawURL     string
	parsedURL  *url.URL
	server     *config.ServerDetails
	repository string
	isPyPI     bool
}

type pipenvEndpoint struct {
	scheme     string
	host       string
	basePath   string
	repository string
}

func (e pipenvEndpoint) String() string {
	return fmt.Sprintf("%s://%s%s/api/pypi/%s", e.scheme, e.host, e.basePath, e.repository)
}

type pipfileVariableError struct {
	Source   string
	Variable string
}

func (e *pipfileVariableError) Error() string {
	return fmt.Sprintf("pipenv: source %q references unset environment variable %q", e.Source, e.Variable)
}

func expandPipfileEnvVars(raw, sourceName string, environment map[string]string) (string, error) {
	return expandPipfileEnvVarsForOS(raw, sourceName, environment, runtime.GOOS)
}

func expandPipfileEnvVarsForOS(raw, sourceName string, environment map[string]string, goos string) (string, error) {
	if strings.Contains(pipfileEnvVarRegex.ReplaceAllString(raw, ""), "$") {
		return "", fmt.Errorf("pipenv: source %q contains a malformed environment variable reference", sourceName)
	}
	var expansionErr error
	expand := func(pattern *regexp.Regexp, value string) string {
		return pattern.ReplaceAllStringFunc(value, func(match string) string {
			if match == "%%" { // cmd.exe/ntpath convention: an escaped literal '%'
				return "%"
			}
			if pipfilePercentEncodedByte.MatchString(match) {
				// A URL percent-encoded byte (e.g. %40, %2F), not a %VAR% reference.
				// Leave it untouched here; url.Parse decodes it once the caller parses the URL.
				return match
			}
			groups := pattern.FindStringSubmatch(match)
			name := ""
			for _, group := range groups[1:] {
				if group != "" {
					name = group
					break
				}
			}
			expanded, ok := environment[name]
			if !ok && goos == "windows" {
				for environmentName, value := range environment {
					if strings.EqualFold(environmentName, name) {
						expanded, ok = value, true
						break
					}
				}
			}
			if !ok {
				expansionErr = &pipfileVariableError{Source: sourceName, Variable: name}
				return match
			}
			return expanded
		})
	}
	if goos == "windows" {
		expanded := expand(pipfileWindowsExpandVars, raw)
		if expansionErr != nil {
			return "", expansionErr
		}
		return expanded, nil
	}
	expanded := expand(pipfileEnvVarRegex, raw)
	if expansionErr != nil {
		return "", expansionErr
	}
	return expanded, nil
}

func pipfileEnvironment(pipfilePath string) (map[string]string, error) {
	environment, err := readPipenvDotenv(pipfilePath)
	if err != nil {
		return nil, err
	}
	for _, entry := range os.Environ() {
		name, value, ok := strings.Cut(entry, "=")
		if ok {
			environment[name] = value
		}
	}
	return environment, nil
}

// readPipenvDotenv reads the project's .env file, unless PIPENV_DONT_LOAD_ENV is set.
func readPipenvDotenv(pipfilePath string) (map[string]string, error) {
	environment := map[string]string{}
	if envPath := pipenvDotenvPath(pipfilePath); envPath != "" {
		envFile, err := gotenv.Read(envPath) // #nosec G304 -- Pipenv supports a user-selected dotenv path
		if err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("pipenv: failed to parse environment file %q", filepath.Base(envPath))
		}
		for name, value := range envFile {
			environment[name] = value
		}
	}
	return environment, nil
}

// pipenvDotenvPath returns the path of the project's .env file, or "" if PIPENV_DONT_LOAD_ENV is set.
func pipenvDotenvPath(pipfilePath string) string {
	dontLoad := strings.ToLower(strings.TrimSpace(os.Getenv("PIPENV_DONT_LOAD_ENV")))
	if dontLoad == "1" || dontLoad == "true" || dontLoad == "yes" || dontLoad == "on" {
		return ""
	}
	if envPath := os.Getenv("PIPENV_DOTENV_LOCATION"); envPath != "" {
		if !filepath.IsAbs(envPath) {
			envPath = filepath.Join(filepath.Dir(pipfilePath), envPath)
		}
		return envPath
	}
	return filepath.Join(filepath.Dir(pipfilePath), ".env")
}

func parseArtifactoryPypiURL(rawURL string) (*config.ServerDetails, string) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" ||
		(!strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https")) {
		return nil, ""
	}
	const pypiSegment = "/api/pypi/"
	pypiIdx := strings.Index(u.Path, pypiSegment)
	if pypiIdx < 0 {
		return nil, ""
	}
	parts := strings.Split(strings.Trim(strings.TrimPrefix(u.Path[pypiIdx:], pypiSegment), "/"), "/")
	if len(parts) != 2 || !validPipenvRepository(parts[0]) || parts[1] != "simple" {
		return nil, ""
	}
	repoName := parts[0]
	artURL := fmt.Sprintf("%s://%s%s", u.Scheme, u.Host, u.Path[:pypiIdx+1])
	sd := &config.ServerDetails{ArtifactoryUrl: artURL}
	if u.User != nil {
		sd.User = u.User.Username()
		if p, ok := u.User.Password(); ok {
			sd.Password = p
		}
	}
	return sd, repoName
}

func parsePipfileSource(index int, source pipfileSource, environment map[string]string) (pipfileSourceRecord, error) {
	if strings.TrimSpace(source.Name) == "" {
		return pipfileSourceRecord{}, fmt.Errorf("pipenv: [[source]] entry %d has no name", index+1)
	}
	if strings.TrimSpace(source.URL) == "" {
		return pipfileSourceRecord{}, fmt.Errorf("pipenv: source %q has no URL", source.Name)
	}
	expanded, err := expandPipfileEnvVars(source.URL, source.Name, environment)
	if err != nil {
		return pipfileSourceRecord{}, err
	}
	u, err := url.Parse(expanded)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" ||
		(!strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https")) {
		return pipfileSourceRecord{}, fmt.Errorf("pipenv: source %q has an invalid absolute URL", source.Name)
	}
	if u.User != nil {
		user := u.User.Username()
		password, hasPassword := u.User.Password()
		if user == "" || !hasPassword || password == "" {
			return pipfileSourceRecord{}, fmt.Errorf("pipenv: source %q has incomplete URL credentials", source.Name)
		}
	}
	sd, repo := parseArtifactoryPypiURL(expanded)
	return pipfileSourceRecord{
		index:      index,
		name:       source.Name,
		rawURL:     source.URL,
		parsedURL:  u,
		server:     sd,
		repository: repo,
		isPyPI:     strings.EqualFold(u.Hostname(), "pypi.org") && path.Clean(u.Path) == "/simple",
	}, nil
}

func packageIndex(spec any) (string, bool, error) {
	value, ok := spec.(map[string]any)
	if !ok {
		return "", false, nil
	}
	indexValue, exists := value["index"]
	if !exists {
		return "", false, nil
	}
	index, ok := indexValue.(string)
	if !ok || strings.TrimSpace(index) == "" {
		return "", false, errors.New("index must be a non-empty string")
	}
	return index, true, nil
}

func effectivePipfileSourceNames(cfg pipfileConfig) ([]string, error) {
	if len(cfg.Sources) == 0 {
		for packageName, spec := range cfg.Packages {
			if _, assigned, err := packageIndex(spec); err != nil || assigned {
				return nil, fmt.Errorf("pipenv: package %q assigns an index but Pipfile has no [[source]] entries", packageName)
			}
		}
		for packageName, spec := range cfg.DevPackages {
			if _, assigned, err := packageIndex(spec); err != nil || assigned {
				return nil, fmt.Errorf("pipenv: dev package %q assigns an index but Pipfile has no [[source]] entries", packageName)
			}
		}
		return nil, nil
	}

	// Sources[0] is effective only for index-less packages (or when there are none);
	// an index-assigned package never falls back to it (pipenv dependency-confusion fix).
	names := map[string]struct{}{}
	addSpecs := func(section string, specs map[string]any) error {
		for packageName, spec := range specs {
			index, assigned, err := packageIndex(spec)
			if err != nil {
				return fmt.Errorf("pipenv: %s package %q has invalid index assignment: %w", section, packageName, err)
			}
			if assigned {
				names[index] = struct{}{}
			} else {
				names[cfg.Sources[0].Name] = struct{}{}
			}
		}
		return nil
	}
	if err := addSpecs("regular", cfg.Packages); err != nil {
		return nil, err
	}
	if err := addSpecs("development", cfg.DevPackages); err != nil {
		return nil, err
	}
	if len(names) == 0 {
		names[cfg.Sources[0].Name] = struct{}{}
	}
	if cfg.Pipenv.InstallSearchAllSources {
		for _, source := range cfg.Sources {
			names[source.Name] = struct{}{}
		}
	}
	effective := make([]string, 0, len(names))
	for _, source := range cfg.Sources {
		if _, ok := names[source.Name]; ok {
			effective = append(effective, source.Name)
			delete(names, source.Name)
		}
	}
	if len(names) > 0 {
		for name := range names {
			return nil, fmt.Errorf("pipenv: package index assignment references unknown source %q", name)
		}
	}
	return effective, nil
}

func readPipfileConfig(pipfilePath string) (pipfileConfig, []pipfileSourceRecord, []string, error) {
	var cfg pipfileConfig
	if _, err := toml.DecodeFile(pipfilePath, &cfg); err != nil {
		return cfg, nil, nil, err
	}
	effective, err := effectivePipfileSourceNames(cfg)
	if err != nil {
		return cfg, nil, nil, err
	}
	effectiveSet := make(map[string]struct{}, len(effective))
	for _, name := range effective {
		effectiveSet[name] = struct{}{}
	}
	environment, err := pipfileEnvironment(pipfilePath)
	if err != nil {
		return cfg, nil, nil, err
	}
	records := make([]pipfileSourceRecord, 0, len(cfg.Sources))
	nameCounts := make(map[string]int, len(cfg.Sources))
	for _, source := range cfg.Sources {
		nameCounts[source.Name]++
	}
	for i, source := range cfg.Sources {
		if _, isEffective := effectiveSet[source.Name]; isEffective && nameCounts[source.Name] > 1 {
			return cfg, nil, nil, fmt.Errorf("pipenv: Pipfile declares duplicate source name %q", source.Name)
		}
		if _, isEffective := effectiveSet[source.Name]; !isEffective {
			records = append(records, pipfileSourceRecord{index: i, name: source.Name, rawURL: source.URL})
			continue
		}
		record, err := parsePipfileSource(i, source, environment)
		if err != nil {
			return cfg, nil, nil, err
		}
		records = append(records, record)
	}
	return cfg, records, effective, nil
}

func endpointFromServer(server *config.ServerDetails, repository string) (pipenvEndpoint, error) {
	if server == nil || server.GetArtifactoryUrl() == "" || !validPipenvRepository(repository) {
		return pipenvEndpoint{}, errors.New("server URL and repository are required")
	}
	u, err := url.Parse(server.GetArtifactoryUrl())
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(!strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https")) {
		return pipenvEndpoint{}, errors.New("invalid Artifactory URL")
	}
	cleanBasePath := strings.TrimSuffix(path.Clean(u.Path), "/")
	if cleanBasePath != strings.TrimSuffix(u.Path, "/") {
		return pipenvEndpoint{}, errors.New("invalid Artifactory URL path")
	}
	return pipenvEndpoint{
		scheme:     strings.ToLower(u.Scheme),
		host:       normalizedURLHost(u),
		basePath:   cleanBasePath,
		repository: repository,
	}, nil
}

func validPipenvRepository(repository string) bool {
	return repository != "" && repository != "." && repository != ".." &&
		!strings.ContainsAny(repository, `/\`)
}

func endpointFromSource(record pipfileSourceRecord) (pipenvEndpoint, error) {
	if record.server == nil || record.repository == "" {
		return pipenvEndpoint{}, fmt.Errorf("source %q is not an Artifactory PyPI source", record.name)
	}
	return endpointFromServer(record.server, record.repository)
}

func normalizedURLHost(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	return host + ":" + port
}

func samePipenvEndpoint(left, right pipenvEndpoint) bool {
	return left.scheme == right.scheme && left.host == right.host &&
		left.basePath == right.basePath && left.repository == right.repository
}

type credentialState int

const (
	noCredentials credentialState = iota
	completeCredentials
	partialCredentials
)

func serverCredentialState(server *config.ServerDetails) credentialState {
	if server == nil {
		return noCredentials
	}
	if server.GetAccessToken() != "" {
		return completeCredentials
	}
	hasUser := server.GetUser() != ""
	hasPassword := server.GetPassword() != ""
	if hasUser != hasPassword {
		return partialCredentials
	}
	if hasUser {
		return completeCredentials
	}
	return noCredentials
}

func sameCredentials(left, right *config.ServerDetails) bool {
	return left.GetUser() == right.GetUser() && left.GetPassword() == right.GetPassword() &&
		left.GetAccessToken() == right.GetAccessToken()
}

func mergePipenvCredentials(target *config.ServerDetails, targetEndpoint pipenvEndpoint, sourceCredentials []*config.ServerDetails, fallback *config.ServerDetails) (*config.ServerDetails, error) {
	merged := *target
	fallbackMatches := false
	if fallback != nil {
		fallbackEndpoint, err := endpointFromServer(fallback, targetEndpoint.repository)
		fallbackMatches = err == nil && samePipenvEndpoint(fallbackEndpoint, targetEndpoint)
		if fallbackMatches {
			merged = *fallback
			merged.ArtifactoryUrl = target.GetArtifactoryUrl()
		}
	}
	merged.User, merged.Password, merged.AccessToken = "", "", ""

	var selected *config.ServerDetails
	for _, source := range sourceCredentials {
		switch serverCredentialState(source) {
		case partialCredentials:
			return nil, errors.New("pipenv: selected Pipfile source has incomplete credentials")
		case completeCredentials:
			if selected != nil && !sameCredentials(selected, source) {
				return nil, errors.New("pipenv: effective Pipfile sources contain conflicting credentials")
			}
			selected = source
		}
	}
	if selected == nil {
		switch serverCredentialState(target) {
		case partialCredentials:
			return nil, errors.New("pipenv: configured resolver has incomplete credentials")
		case completeCredentials:
			selected = target
		}
	}
	if selected == nil && fallbackMatches {
		switch serverCredentialState(fallback) {
		case partialCredentials:
			return nil, errors.New("pipenv: matching JFrog server has incomplete credentials")
		case completeCredentials:
			selected = fallback
		}
	}
	if selected != nil {
		merged.User = selected.GetUser()
		if selected.GetAccessToken() != "" {
			merged.AccessToken = selected.GetAccessToken()
		} else {
			merged.Password = selected.GetPassword()
		}
	}
	return &merged, nil
}

// ResolvePipfileArtifactorySource derives and validates Pipenv's effective sources.
func ResolvePipfileArtifactorySource(pipfilePath string, configuredServer *config.ServerDetails, configuredRepo string, fallbackServer *config.ServerDetails) (*config.ServerDetails, string, error) {
	_, records, effectiveNames, err := readPipfileConfig(pipfilePath)
	if err != nil {
		return nil, "", err
	}
	byName := make(map[string]pipfileSourceRecord, len(records))
	for _, record := range records {
		byName[record.name] = record
	}

	var target *config.ServerDetails
	var targetEndpoint pipenvEndpoint
	if configuredRepo != "" {
		target = configuredServer
		targetEndpoint, err = endpointFromServer(configuredServer, configuredRepo)
		if err != nil {
			return nil, "", fmt.Errorf("pipenv: invalid configured resolver: %w", err)
		}
	} else {
		for _, name := range effectiveNames {
			record := byName[name]
			if record.repository == "" {
				continue
			}
			target = record.server
			targetEndpoint, err = endpointFromSource(record)
			if err != nil {
				return nil, "", err
			}
			configuredRepo = record.repository
			break
		}
		if target == nil {
			return nil, "", nil
		}
	}

	var matchingSourceCredentials []*config.ServerDetails
	for _, name := range effectiveNames {
		record := byName[name]
		if record.repository == "" {
			if target != nil && record.isPyPI {
				continue
			}
			return nil, "", fmt.Errorf("pipenv: source %q does not use the configured Artifactory repository", record.name)
		}
		sourceEndpoint, endpointErr := endpointFromSource(record)
		if endpointErr != nil {
			return nil, "", endpointErr
		}
		if !samePipenvEndpoint(sourceEndpoint, targetEndpoint) {
			return nil, "", fmt.Errorf("pipenv: source %q uses %s instead of %s", record.name, sourceEndpoint, targetEndpoint)
		}
		matchingSourceCredentials = append(matchingSourceCredentials, record.server)
	}
	if target.GetArtifactoryUrl() == "" {
		target = &config.ServerDetails{ArtifactoryUrl: targetEndpoint.scheme + "://" + targetEndpoint.host + targetEndpoint.basePath + "/"}
	}
	merged, err := mergePipenvCredentials(target, targetEndpoint, matchingSourceCredentials, fallbackServer)
	if err != nil {
		return nil, "", err
	}
	return merged, configuredRepo, nil
}

func ParsePipfileArtifactorySource(pipfilePath string) (*config.ServerDetails, string, error) {
	return ResolvePipfileArtifactorySource(pipfilePath, nil, "", nil)
}

// ParsePipConfigIndexUrl extracts Artifactory server details and repo name from the
// [global] index-url, merging paths in order (later overrides earlier), pip-style.
// sourcePath is the file the winning value came from, for logging/errors.
func ParsePipConfigIndexUrl(paths ...string) (serverDetails *config.ServerDetails, repoName string, sourcePath string, err error) {
	var rawURL string
	for _, path := range paths {
		found, indexURL, fileErr := pipConfigGlobalIndexURL(path)
		if fileErr != nil {
			return nil, "", "", fileErr
		}
		if found {
			rawURL = indexURL
			sourcePath = path
		}
	}
	if rawURL == "" {
		return nil, "", "", nil
	}
	sd, repo := parseArtifactoryPypiURL(rawURL)
	if sd == nil {
		parsed, parseErr := url.Parse(rawURL)
		if parseErr != nil || parsed.Scheme == "" || parsed.Host == "" || strings.Contains(rawURL, "/api/pypi/") {
			return nil, "", "", fmt.Errorf("pip config \"%s\" [global] index-url is not a valid Artifactory PyPI URL", sourcePath)
		}
		return sd, repo, sourcePath, nil
	}
	if serverCredentialState(sd) == partialCredentials {
		return nil, "", "", fmt.Errorf("pip config %q [global] index-url has incomplete URL credentials", sourcePath)
	}
	return sd, repo, sourcePath, nil
}

// pipConfigGlobalIndexURL reads a single pip config file's [global] index-url.
// found is false (with no error) when the file is missing or has no such key.
func pipConfigGlobalIndexURL(pipConfPath string) (found bool, rawURL string, err error) {
	data, readErr := os.ReadFile(pipConfPath) // #nosec G304 -- path is DefaultPipConfPaths() or PIP_CONFIG_FILE env var, not attacker-controlled
	if readErr != nil {
		if os.IsNotExist(readErr) {
			log.Debug(fmt.Sprintf("pip.conf not found at %s", pipConfPath))
			return false, "", nil
		}
		return false, "", fmt.Errorf("failed to read pip config %q: %w", pipConfPath, readErr)
	}
	// AllowShadows/AllowNonUniqueSections surface duplicates instead of silently picking one.
	cfg, loadErr := ini.LoadSources(ini.LoadOptions{AllowNonUniqueSections: true, AllowShadows: true}, data)
	if loadErr != nil {
		return false, "", fmt.Errorf("failed to parse pip config %q: %w", pipConfPath, loadErr)
	}
	var globalSections []*ini.Section
	for _, section := range cfg.Sections() {
		if strings.EqualFold(section.Name(), "global") {
			globalSections = append(globalSections, section)
		}
	}
	if len(globalSections) > 1 {
		return false, "", fmt.Errorf("pip config %q defines [global] more than once", pipConfPath)
	}
	if len(globalSections) == 0 {
		return false, "", nil
	}
	var indexURLKey *ini.Key
	for _, key := range globalSections[0].Keys() {
		if !strings.EqualFold(key.Name(), "index-url") {
			continue
		}
		if indexURLKey != nil {
			return false, "", fmt.Errorf("pip config %q defines index-url more than once in [global]", pipConfPath)
		}
		indexURLKey = key
	}
	if indexURLKey == nil {
		return false, "", nil
	}
	if shadows := indexURLKey.ValueWithShadows(); len(shadows) > 1 {
		return false, "", fmt.Errorf("pip config %q defines index-url more than once in [global]", pipConfPath)
	}
	rawURL = strings.Trim(strings.TrimSpace(indexURLKey.Value()), `"'`)
	return rawURL != "", rawURL, nil
}

// DefaultPipConfPaths returns pip's user-level config candidates: legacy,
// then modern (overrides legacy), then PIP_CONFIG_FILE if set (overrides
// both). An existing PIP_CONFIG_FILE skips legacy/modern, matching pip.
func DefaultPipConfPaths() []string {
	envConfigFile := os.Getenv("PIP_CONFIG_FILE")
	if envConfigFile != "" {
		if _, err := os.Stat(envConfigFile); err == nil { // #nosec G703 -- env-provided path, mirrors pip's own PIP_CONFIG_FILE handling
			return []string{envConfigFile}
		}
	}
	home, _ := os.UserHomeDir()
	basename := "pip.conf"
	legacyDir := filepath.Join(home, ".pip")
	if runtime.GOOS == "windows" {
		basename = "pip.ini"
		legacyDir = filepath.Join(home, "pip")
	}
	paths := []string{filepath.Join(legacyDir, basename), filepath.Join(modernPipConfDir(home), basename)}
	if envConfigFile != "" {
		paths = append(paths, envConfigFile)
	}
	return paths
}

// modernPipConfDir mirrors pip's platformdirs: on macOS, Application Support
// only if it already exists, else XDG/APPDATA config dir.
func modernPipConfDir(home string) string {
	if runtime.GOOS == "windows" {
		appData := os.Getenv("APPDATA")
		if appData == "" {
			appData = filepath.Join(os.Getenv("USERPROFILE"), "AppData", "Roaming")
		}
		return filepath.Join(appData, "pip")
	}
	if runtime.GOOS == "darwin" {
		appSupportDir := filepath.Join(home, "Library", "Application Support", "pip")
		if info, err := os.Stat(appSupportDir); err == nil && info.IsDir() { // #nosec G703 -- fixed home-relative path, not attacker-controlled
			return appSupportDir
		}
	}
	configHome := os.Getenv("XDG_CONFIG_HOME")
	if configHome == "" {
		configHome = filepath.Join(home, ".config")
	}
	return filepath.Join(configHome, "pip")
}

// pipfileSourceHeaderRegex matches the start of a [[source]] array-of-tables entry.
var pipfileSourceHeaderRegex = regexp.MustCompile(`(?m)^\s*\[\[\s*source\s*\]\]\s*(?:#.*)?$`)

// pipfileTableHeaderRegex matches the start of any TOML table / array-of-tables
// header, used to find where a [[source]] block ends.
var pipfileTableHeaderRegex = regexp.MustCompile(`(?m)^\[`)

// pipfileUrlValueRegex locates a `url = ...` assignment and captures the quoted
// value in group 1 (double-quoted) or group 2 (single-quoted), so callers can
// replace only that value's exact byte span — leaving whitespace, other keys,
// and comments untouched.
var pipfileUrlValueRegex = regexp.MustCompile(`(?m)^\s*url\s*=\s*(?:"([^"]*)"|'([^']*)')`)

type pipfileURLSpan struct {
	start int
	end   int
}

func findPipfileSourceURLSpans(content string) []pipfileURLSpan {
	var spans []pipfileURLSpan
	for _, h := range pipfileSourceHeaderRegex.FindAllStringIndex(content, -1) {
		blockStart := h[1]
		blockEnd := len(content)
		if next := pipfileTableHeaderRegex.FindStringIndex(content[blockStart:]); next != nil {
			blockEnd = blockStart + next[0]
		}
		block := content[blockStart:blockEnd]
		m := pipfileUrlValueRegex.FindStringSubmatchIndex(block)
		if m == nil {
			spans = append(spans, pipfileURLSpan{start: -1, end: -1})
			continue
		}
		localStart, localEnd := m[2], m[3]
		if localStart == -1 {
			localStart, localEnd = m[4], m[5]
		}
		if localStart == -1 {
			spans = append(spans, pipfileURLSpan{start: -1, end: -1})
			continue
		}
		spans = append(spans, pipfileURLSpan{start: blockStart + localStart, end: blockStart + localEnd})
	}
	return spans
}

func rewriteCurationSourceInPipfile(pipfilePath, repoName, curationUrl string) (found bool, err error) {
	data, err := os.ReadFile(pipfilePath) // #nosec G304 -- temp-dir copy of the project's Pipfile, not attacker-controlled
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, errorutils.CheckError(err)
	}
	cfg, records, effectiveNames, err := readPipfileConfig(pipfilePath)
	if err != nil {
		return false, err
	}
	content := string(data)
	if len(cfg.Sources) == 0 {
		source := fmt.Sprintf("[[source]]\nname = \"jfrog-curation\"\nurl = %q\nverify_ssl = true\n\n", curationUrl)
		updated := source + content
		if err = writePrivatePipfile(pipfilePath, []byte(updated)); err != nil {
			return false, errorutils.CheckError(err)
		}
		return true, nil
	}
	spans := findPipfileSourceURLSpans(content)
	if len(spans) != len(records) {
		return false, errors.New("pipenv: could not map parsed [[source]] entries back to Pipfile")
	}
	effective := make(map[string]struct{}, len(effectiveNames))
	for _, name := range effectiveNames {
		effective[name] = struct{}{}
	}
	var selected []pipfileURLSpan
	for _, record := range records {
		if _, isEffective := effective[record.name]; !isEffective {
			continue
		}
		if record.repository != "" && record.repository != repoName {
			return false, fmt.Errorf("pipenv: source %q uses repository %q instead of %q", record.name, record.repository, repoName)
		}
		if record.repository == "" && !record.isPyPI {
			return false, fmt.Errorf("pipenv: source %q cannot be redirected safely", record.name)
		}
		span := spans[record.index]
		if span.start < 0 {
			return false, fmt.Errorf("pipenv: effective source %q has no quoted URL", record.name)
		}
		selected = append(selected, span)
	}
	if len(selected) == 0 {
		return false, nil
	}
	updated := content
	for i := len(selected) - 1; i >= 0; i-- {
		span := selected[i]
		updated = updated[:span.start] + curationUrl + updated[span.end:]
	}
	if err = writePrivatePipfile(pipfilePath, []byte(updated)); err != nil {
		return false, errorutils.CheckError(err)
	}
	log.Info(fmt.Sprintf("Configured Pipfile [[source]] url for repository %q to use the curation pass-through endpoint", repoName))
	return true, nil
}

func writePrivatePipfile(pipfilePath string, content []byte) error {
	if err := os.WriteFile(pipfilePath, content, 0600); err != nil { // #nosec G703 -- temp-dir Pipfile copy
		return err
	}
	return os.Chmod(pipfilePath, 0600)
}

func installPipenvDeps(params technologies.BuildInfoBomGeneratorParams) (rootDetected bool, restoreEnv func() error, err error) {
	// Set virtualenv path to venv dir
	previousWorkonHome, hadWorkonHome := os.LookupEnv("WORKON_HOME")
	err = os.Setenv("WORKON_HOME", ".jfrog")
	if err != nil {
		return
	}
	restoreEnv = func() error {
		if hadWorkonHome {
			return os.Setenv("WORKON_HOME", previousWorkonHome)
		}
		return os.Unsetenv("WORKON_HOME")
	}
	if params.IsCurationCmd {
		restorePipenvEnv, protectErr := protectPipenvCurationEnvironment(pipfileFile)
		if protectErr != nil {
			return false, restoreEnv, protectErr
		}
		restoreWorkonHome := restoreEnv
		restoreEnv = func() error {
			return errors.Join(restorePipenvEnv(), restoreWorkonHome())
		}
	}
	server := params.ServerDetails
	repo := params.DependenciesRepository
	if repo == "" && params.IsCurationCmd {
		pipConfServer, pipConfRepo, _, pipConfErr := ParsePipConfigIndexUrl(DefaultPipConfPaths()...)
		if pipConfErr != nil {
			return false, restoreEnv, pipConfErr
		}
		server, repo, err = ResolvePipfileArtifactorySource(pipfileFile, pipConfServer, pipConfRepo, params.ServerDetails)
		if err != nil {
			return false, restoreEnv, err
		}
	}
	if repo != "" {
		return false, restoreEnv, runPipenvInstallFromRemoteRegistry(server, repo, params.IsCurationCmd)
	}
	if params.IsCurationCmd {
		return false, restoreEnv, errorutils.CheckErrorf(
			"curation-audit for pipenv requires an Artifactory PyPI resolver. " +
				"Either configure index-url in your user pip.conf via Artifactory 'Set me up', " +
				"or add an Artifactory [[source]] entry to your Pipfile.")
	}
	_, err = executeCommand("pipenv", "install", "-d")
	return false, restoreEnv, err
}

type environmentValue struct {
	name    string
	value   string
	present bool
}

func protectPipenvCurationEnvironment(pipfilePath string) (restore func() error, err error) {
	absolutePipfile, err := filepath.Abs(pipfilePath)
	if err != nil {
		return nil, fmt.Errorf("pipenv: failed to resolve protected Pipfile path: %w", err)
	}
	names := []string{"PIPENV_PIPFILE", "PIPENV_SKIP_LOCK", "PIPENV_IGNORE_PIPFILE"}
	previous := make([]environmentValue, 0, len(names))
	for _, name := range names {
		value, present := os.LookupEnv(name)
		previous = append(previous, environmentValue{name: name, value: value, present: present})
	}
	restore = func() error {
		var restoreErr error
		for _, item := range previous {
			if item.present {
				restoreErr = errors.Join(restoreErr, os.Setenv(item.name, item.value))
			} else {
				restoreErr = errors.Join(restoreErr, os.Unsetenv(item.name))
			}
		}
		return restoreErr
	}
	if err = os.Setenv("PIPENV_PIPFILE", absolutePipfile); err != nil {
		return nil, errors.Join(err, restore())
	}
	for _, name := range names[1:] {
		if err = os.Unsetenv(name); err != nil {
			return nil, errors.Join(err, restore())
		}
	}
	return restore, nil
}

func installPipDeps(params technologies.BuildInfoBomGeneratorParams) (setupFileUsed bool, restoreEnv func() error, err error) {
	restoreEnv = func() error { return nil }
	var pipEnv []string
	if params.IsCurationCmd {
		removeOldCurationPipCache()
		if pipEnv, err = getCurationPipEnv(); err != nil {
			return
		}
	}
	restoreEnv, err = setPipVirtualEnvPath(pipEnv)
	if err != nil {
		return
	}

	remoteUrl := ""
	if params.DependenciesRepository != "" {
		remoteUrl, err = artifactoryutils.GetPypiRepoUrl(params.ServerDetails, params.DependenciesRepository, params.IsCurationCmd)
		if err != nil {
			return
		}
	}

	var reportFileName string
	if params.IsCurationCmd {
		// Try to upgrade pip to 23.0.0; curation requires at least 22.2.0.
		pipVersion, upgradeErr := upgradePipVersion(remoteUrl, pipEnv)
		if upgradeErr != nil {
			log.Warn(fmt.Sprintf("Failed to upgrade pip version, err: %v", upgradeErr))
			pipVersion, _ = getPipVersion()
		}
		// Stop with a clear message instead of running a pip that doesn't support the curation flags.
		if err = validateMinimumPipVersion(pipVersion); err != nil {
			return
		}
		reportFileName = pythonReportFile
	}
	setupFileUsed = params.PipRequirementsFile == ""
	pipInstallArgs := getPipInstallArgs(params.PipRequirementsFile, remoteUrl, reportFileName, params.InstallCommandArgs...)
	var reqErr error
	_, err = executeCommandWithEnv(pipEnv, "python", pipInstallArgs...)
	if err != nil && params.PipRequirementsFile == "" {
		pipInstallArgs = getPipInstallArgs("requirements.txt", remoteUrl, reportFileName, params.InstallCommandArgs...)
		_, reqErr = executeCommandWithEnv(pipEnv, "python", pipInstallArgs...)
		if reqErr != nil {
			// Return Pip install error and log the requirements fallback error.
			log.Debug(reqErr.Error())
		} else {
			err = nil
		}
		setupFileUsed = false
	}
	// When CVS hides the pinned version from the simple-index, pip fails with
	// "No matching distribution found" instead of hitting a 403. Return a
	// structured CvsBlockedError so the curation-audit command can recover
	// policy details via the PyPI metadata-API fallback and still produce a
	// (partial) curation table instead of failing with no report at all.
	if err != nil && params.IsCurationCmd && remoteUrl != "" {
		if combinedOutput := errors.Join(err, reqErr).Error(); isCvsVersionFilteredOutput(combinedOutput) {
			err = &CvsBlockedError{Packages: parseCvsFailedPackages(combinedOutput), Cause: err}
		}
	}
	if err != nil || reqErr != nil {
		if msgToUser := technologies.GetMsgToUserForCurationBlock(params.IsCurationCmd, techutils.Pip, errors.Join(err, reqErr).Error()); msgToUser != "" {
			err = errors.Join(err, errors.New(msgToUser))
		}
	}
	return
}

// getPipVersion returns the temp venv's pip version, e.g. "23.0.1".
func getPipVersion() (string, error) {
	output, err := executeCommand("python", "-m", "pip", "--version")
	if err != nil {
		return "", err
	}
	return parsePipVersion(output), nil
}

// parsePipVersion reads the version from the "pip X.Y.Z from ..." line, skipping anything Python prints before it.
func parsePipVersion(output string) string {
	if match := pipVersionRegex.FindStringSubmatch(output); match != nil {
		return match[1]
	}
	return ""
}

// validateMinimumPipVersion returns an error when the pip version is known and below curationPipRequiredVersion.
func validateMinimumPipVersion(currentVersion string) error {
	if currentVersion == "" || version.NewVersion(currentVersion).AtLeast(curationPipRequiredVersion) {
		return nil
	}
	return errorutils.CheckErrorf("JFrog CLI pip curation requires pip %s or higher. The current version is: %s", curationPipRequiredVersion, currentVersion)
}

// upgradePipVersion upgrades the temp venv's pip if it's older than CurationPipMinimumVersion, without using the pip cache.
// It tries the curation URL first, then pip's default index (as before) if that fails or leaves pip older. It returns the pip version after the upgrade.
// It skips the upgrade when the pip config would install it outside the venv; the scan works from pip 22.2.
func upgradePipVersion(remoteUrl string, pipEnv []string) (pipVersion string, err error) {
	if pipVersion, err = getPipVersion(); err != nil {
		return
	}
	log.Debug("Current pip version in virtual env:", pipVersion)
	if version.NewVersion(pipVersion).AtLeast(CurationPipMinimumVersion) {
		return
	}
	if key := pipConfigInstallLocationKey(pipEnv); key != "" {
		log.Debug(fmt.Sprintf("Skipping the pip upgrade: the pip configuration sets %q, so pip would be installed outside the virtual env", key))
		return
	}
	upgradeArgs := []string{"-m", "pip", "install", "--upgrade", "pip", "--no-cache-dir"}
	if remoteUrl != "" {
		curationArgs := append(slices.Clone(upgradeArgs), artifactoryutils.GetPypiRemoteRegistryFlag(pythonutils.Pip), remoteUrl)
		if pipVersion, err = runPipUpgrade(pipEnv, curationArgs); err == nil && version.NewVersion(pipVersion).AtLeast(CurationPipMinimumVersion) {
			return
		}
		log.Debug(fmt.Sprintf("pip wasn't upgraded through the curation URL (version: %s, error: %v), trying pip's default index", pipVersion, err))
	}
	return runPipUpgrade(pipEnv, upgradeArgs)
}

// pip config keys that make 'pip install' write outside the venv, like their PIP_* env vars.
var pipInstallLocationConfigKeys = []string{"target", "prefix", "root", "user"}

// pipConfigInstallLocationKey returns the first pip config key (e.g. "install.target") that moves installs out of the venv, or "".
func pipConfigInstallLocationKey(pipEnv []string) string {
	output, err := executeCommandWithEnv(pipEnv, "python", "-m", "pip", "config", "list")
	if err != nil {
		log.Debug("Couldn't read the pip configuration:", err.Error())
		return ""
	}
	return findPipInstallLocationKey(output)
}

// findPipInstallLocationKey reads 'pip config list' lines (section.key='value'); "user" counts only when it's not false.
func findPipInstallLocationKey(configList string) string {
	for _, line := range strings.Split(configList, "\n") {
		key, value, found := strings.Cut(strings.TrimSpace(line), "=")
		dot := strings.LastIndex(key, ".")
		if !found || dot < 0 {
			continue
		}
		name := strings.ToLower(key[dot+1:])
		if !slices.Contains(pipInstallLocationConfigKeys, name) {
			continue
		}
		if name == "user" && slices.Contains([]string{"false", "0", "no", "off"}, strings.ToLower(strings.Trim(value, `'"`))) {
			continue
		}
		return key
	}
	return ""
}

// runPipUpgrade runs the pip upgrade and returns the pip version after it; pip can succeed without upgrading (e.g. no newer pip in the index).
func runPipUpgrade(pipEnv, upgradeArgs []string) (string, error) {
	if _, err := executeCommandWithEnv(pipEnv, "python", upgradeArgs...); err != nil {
		return "", err
	}
	return getPipVersion()
}

func executeCommand(executable string, args ...string) (string, error) {
	return executeCommandWithEnv(nil, executable, args...)
}

// executeCommandWithEnv runs the command with the current environment plus extraEnv ("KEY=value").
func executeCommandWithEnv(extraEnv []string, executable string, args ...string) (string, error) {
	if interruptReceived.Load() {
		return "", errorutils.CheckErrorf("not running %q, the run was interrupted", executable)
	}
	installCmd := exec.Command(executable, args...)
	if len(extraEnv) > 0 {
		// extraEnv is given only for curation, whose pip commands must stay in jf's temp venv.
		installCmd.Env = append(withoutPipInstallLocationEnv(os.Environ()), extraEnv...)
	}
	maskedCmdString := coreutils.GetMaskedCommandString(installCmd)
	log.Debug("Running", maskedCmdString)
	var combinedOutput bytes.Buffer
	installCmd.Stdout, installCmd.Stderr = &combinedOutput, &combinedOutput
	err := installCmd.Start()
	if err == nil {
		defer trackRunningCommand(installCmd.Process)()
		err = installCmd.Wait()
	}
	output := combinedOutput.Bytes()
	if err != nil {
		technologies.LogExecutableVersion(executable)
		return string(output), errorutils.CheckErrorf("%q command failed: %s - %s", maskedCmdString, err.Error(), output)
	}
	return string(output), nil
}

// Curation flags: resolve without installing (--dry-run) and without writing the pip cache (--no-cache-dir).
var curationPipMetadataOnlyArgs = []string{"--dry-run", "--no-cache-dir"}

// pip's temp dir, inside jf's temp working dir, so it's removed with it even when the scan is stopped.
const curationPipTempDirName = ".jfrog-pip-tmp"

// removeOldCurationPipCache removes the pip cache older JFrog CLI versions kept in the curation folder; it's no longer used.
func removeOldCurationPipCache() {
	curationCacheDir, err := utils.GetCurationCacheFolder()
	if err != nil {
		return
	}
	oldPipCacheDir := filepath.Join(curationCacheDir, "pip")
	if _, err = os.Stat(oldPipCacheDir); err != nil {
		return
	}
	log.Debug("Removing the old curation pip cache, no longer used:", oldPipCacheDir)
	if err = os.RemoveAll(oldPipCacheDir); err != nil {
		log.Debug("Failed to remove the old curation pip cache:", err.Error())
	}
}

// pipInstallLocationEnvVars move pip installs out of the venv: e.g. with PIP_TARGET or PIP_PREFIX set,
// 'pip install --upgrade pip' writes pip to the user's folder and removes it from the venv.
var pipInstallLocationEnvVars = []string{"PIP_TARGET", "PIP_PREFIX", "PIP_ROOT", "PIP_USER"}

// withoutPipInstallLocationEnv returns env without pipInstallLocationEnvVars.
func withoutPipInstallLocationEnv(env []string) []string {
	return slices.DeleteFunc(slices.Clone(env), func(entry string) bool {
		name, _, _ := strings.Cut(entry, "=")
		return slices.Contains(pipInstallLocationEnvVars, strings.ToUpper(name))
	})
}

// getCurationPipEnv returns the env for curation pip runs: no pip cache, also in sub-processes pip starts
// (e.g. .tar.gz builds), and pip's temp files inside the current (temp working) dir.
func getCurationPipEnv() ([]string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return nil, errorutils.CheckError(err)
	}
	pipTempDir := filepath.Join(wd, curationPipTempDirName)
	if err = os.MkdirAll(pipTempDir, 0o700); err != nil {
		return nil, errorutils.CheckError(err)
	}
	// TMPDIR is read on Linux/macOS, TEMP and TMP on Windows.
	// VIRTUALENV_OVERRIDE_APP_DATA keeps virtualenv's app-data (used when 'python -m venv' fails) out of the user's home.
	return []string{"PIP_NO_CACHE_DIR=1", "TMPDIR=" + pipTempDir, "TEMP=" + pipTempDir, "TMP=" + pipTempDir,
		virtualenvAppDataEnv + "=" + filepath.Join(pipTempDir, virtualenvAppDataDirName)}, nil
}

// getPipInstallArgs returns the 'pip install' arguments.
// A reportFileName means curation: adds --report, --dry-run and --no-cache-dir.
func getPipInstallArgs(requirementsFile, remoteUrl, reportFileName string, customArgs ...string) []string {
	args := []string{"-m", "pip", "install"}
	if requirementsFile == "" {
		// Run 'pip install .'
		args = append(args, ".")
	} else {
		// Run pip 'install -r requirements <requirementsFile>'
		args = append(args, "-r", requirementsFile)
	}
	if remoteUrl != "" {
		args = append(args, artifactoryutils.GetPypiRemoteRegistryFlag(pythonutils.Pip), remoteUrl)
	}
	if reportFileName != "" {
		// For report to include download urls, pip should ignore installed packages.
		args = append(args, "--ignore-installed")
		args = append(args, "--report", reportFileName)
		args = append(args, curationPipMetadataOnlyArgs...)
	}
	args = append(args, parseCustomArgs(remoteUrl, reportFileName, customArgs...)...)
	return args
}

func parseCustomArgs(remoteUrl, reportFileName string, customArgs ...string) (args []string) {
	for i := 0; i < len(customArgs); i++ {
		if reportFileName != "" {
			if slices.Contains(curationPipMetadataOnlyArgs, customArgs[i]) {
				// will be added by default
				continue
			}
		}
		if strings.Contains(customArgs[i], "-r") {
			log.Warn("The -r flag is not supported in the custom arguments list. use the 'PipRequirementsFile' instead.")
			i++
			continue
		}
		if strings.Contains(customArgs[i], "--cache-dir") {
			if reportFileName != "" {
				log.Warn("The --cache-dir flag is not supported in the custom arguments list. skipping...")
			} else if i+1 < len(customArgs) {
				args = append(args, customArgs[i], customArgs[i+1])
			}
			i++
			continue
		}
		if reportFileName != "" {
			if strings.Contains(customArgs[i], "--report") {
				log.Warn("The --report flag is not supported in the custom arguments list. skipping...")
				i++
				continue
			}
			if strings.Contains(customArgs[i], "--ignore-installed") {
				// will be added by default
				continue
			}
		}
		if remoteUrl != "" && strings.Contains(customArgs[i], artifactoryutils.GetPypiRemoteRegistryFlag(pythonutils.Pip)) {
			log.Warn("The remote registry flag is not supported in the custom arguments list. skipping...")
			i++
			continue
		}
		args = append(args, customArgs[i])
	}
	return
}

func runPipenvInstallFromRemoteRegistry(server *config.ServerDetails, depsRepoName string, isCurationCmd bool) (err error) {
	if !isCurationCmd {
		rtURL, err := artifactoryutils.GetPypiRepoUrl(server, depsRepoName, false)
		if err != nil {
			return err
		}
		pipenvPath, lookupErr := resolveExecutablePath("pipenv")
		if lookupErr != nil {
			return errorutils.CheckErrorf("could not resolve %q on PATH: %s", "pipenv", lookupErr.Error())
		}
		_, err = executeCommand(pipenvPath, "install", "-d",
			artifactoryutils.GetPypiRemoteRegistryFlag(pythonutils.Pipenv), rtURL)
		return err
	}
	if err = validateMinimumPipenvVersion(); err != nil {
		return err
	}
	// pipenv is confirmed installed by the check above; resolve it once to an absolute path and
	// reuse that path below rather than letting exec.Command re-resolve the bare name "pipenv".
	pipenvPath, lookupErr := resolveExecutablePath("pipenv")
	if lookupErr != nil {
		return errorutils.CheckErrorf("could not resolve %q on PATH: %s", "pipenv", lookupErr.Error())
	}

	rtURL, username, password, err := artifactoryutils.GetPypiRepoUrlWithCredentials(server, depsRepoName, true)
	if err != nil {
		return err
	}
	safeURL := rtURL.String()
	if password != "" {
		rtURL.User = url.UserPassword(username, password)
	}
	credentialURL := rtURL.String()
	run := func(args ...string) error {
		_, runErr := executeCommandSanitized(pipenvPath, args, safeURL, credentialURL, password, server.GetAccessToken())
		return runErr
	}
	// Check the lock before changing the Pipfile, or it would always look out of date.
	lockUpToDate, err := isPipenvLockUpToDate(run)
	if err != nil {
		return err
	}
	found, rewriteErr := rewriteCurationSourceInPipfile(pipfileFile, depsRepoName, credentialURL)
	if rewriteErr != nil {
		return rewriteErr
	}
	if !found {
		return errorutils.CheckErrorf("pipenv: no effective Pipfile source could be configured for repository %q", depsRepoName)
	}

	installErr := runPipenvCurationDryRun(run, lockUpToDate, credentialURL)
	if installErr != nil {
		combined := installErr.Error()
		if isCvsVersionFilteredOutput(combined) {
			return &CvsBlockedError{Packages: parseCvsFailedPackages(combined), Cause: installErr}
		}
		// build-info-go's IsForbiddenOutput has no pipenv case yet; check directly.
		if strings.Contains(strings.ToLower(combined), "http error 403") {
			msgToUser := fmt.Sprintf(technologies.CurationErrorMsgToUserTemplate, techutils.Pipenv)
			return errors.Join(installErr, errors.New(msgToUser))
		}
	}
	return installErr
}

func executeCommandSanitized(executable string, args []string, safeURL string, secrets ...string) (string, error) {
	if interruptReceived.Load() {
		return "", errorutils.CheckErrorf("not running %q, the run was interrupted", executable)
	}
	installCmd := exec.Command(executable, args...) // #nosec G204 -- internal executable and arguments
	environment, err := pipenvCurationEnvironment(pipfileFile)
	if err != nil {
		return "", err
	}
	if installCmd.Env, err = isolatePipenvEnvironment(environment); err != nil {
		return "", err
	}
	maskedCmdString := coreutils.GetMaskedCommandString(installCmd)
	log.Debug("Running", maskedCmdString)
	var output bytes.Buffer
	installCmd.Stdout, installCmd.Stderr = &output, &output
	if err = installCmd.Start(); err == nil {
		untrack := trackRunningCommand(installCmd.Process)
		err = installCmd.Wait()
		untrack()
	}
	sanitized := output.String()
	if safeURL != "" {
		for _, secretURL := range secrets {
			if strings.Contains(secretURL, "://") {
				sanitized = strings.ReplaceAll(sanitized, secretURL, safeURL)
			}
		}
	}
	sanitized = utils.MaskSensitiveData("url", sanitized)
	for _, secret := range secrets {
		if secret == "" || strings.Contains(secret, "://") {
			continue
		}
		sanitized = strings.ReplaceAll(sanitized, secret, "****")
		sanitized = strings.ReplaceAll(sanitized, url.PathEscape(secret), "****")
		sanitized = strings.ReplaceAll(sanitized, url.QueryEscape(secret), "****")
	}
	if err != nil {
		technologies.LogExecutableVersion(executable)
		return sanitized, errorutils.CheckErrorf("%q command failed: %s - %s", maskedCmdString, err.Error(), sanitized)
	}
	return sanitized, nil
}

func pipenvCurationEnvironment(pipfilePath string) ([]string, error) {
	absolutePipfile, err := filepath.Abs(pipfilePath)
	if err != nil {
		return nil, fmt.Errorf("pipenv: failed to resolve protected Pipfile path: %w", err)
	}
	blocked := []string{"PIPENV_PIPFILE", "PIPENV_SKIP_LOCK", "PIPENV_IGNORE_PIPFILE"}
	environment := make([]string, 0, len(os.Environ())+1)
	for _, entry := range os.Environ() {
		name, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		remove := false
		for _, blockedName := range blocked {
			if strings.EqualFold(name, blockedName) {
				remove = true
				break
			}
		}
		if !remove {
			environment = append(environment, entry)
		}
	}
	return append(environment, "PIPENV_PIPFILE="+absolutePipfile), nil
}

// Pipenv curation resolves the locked packages with a pip dry run, so nothing is installed.
// All files stay in jf's temp dir, which is removed after the scan.

const (
	// The project's own venv: a folder, or a file with the venv's path.
	pipenvProjectVenvName = ".venv"
	// The Python the user chose: a version, a name or a path. It wins over the Pipfile's.
	pipenvPythonEnv = "PIPENV_PYTHON"
	// Where Python writes its .pyc files, if the user set it.
	pythonPycachePrefixEnv = "PYTHONPYCACHEPREFIX"
	// Holds the scan's venv, inside jf's temp dir.
	pipenvVenvsDirName = ".jfrog"
	// Pipenv's cache, inside jf's temp dir.
	pipenvCurationCacheDirName = ".jfrog-pipenv-cache"
	// Git checkouts of editable packages, inside jf's temp dir.
	pipenvSrcDirName = ".jfrog-pipenv-src"
	// Pipenv's other lock file: pylock.toml or pylock.<name>.toml.
	pipenvPylockPattern = "pylock*.toml"
	// The only source in the temp lock: the curation endpoint.
	pipenvCurationSourceName = "jfrog-curation"
	pipenvLockMetaKey        = "_meta"
	pipenvReportFilePrefix   = "jfrog-pipenv-report"
	// Prints the venv's marker values and installed packages, formatted like pip's report.
	pipenvVenvReportScript = `import json, os, platform, sys
try:
    from importlib.metadata import distributions
    installed = list(distributions())
except ImportError:
    installed = []
v = sys.implementation.version
print(json.dumps({"install": [{"metadata": {"name": d.metadata["Name"], "version": d.version, "requires_dist": d.requires}} for d in installed],
"environment": {"implementation_name": sys.implementation.name, "os_name": os.name,
"implementation_version": "%d.%d.%d" % tuple(v[:3]) + ("" if v[3] == "final" else v[3][0] + str(v[4])),
"platform_machine": platform.machine(), "platform_python_implementation": platform.python_implementation(), "platform_release": platform.release(),
"platform_system": platform.system(), "platform_version": platform.version(), "python_full_version": platform.python_version(),
"python_version": ".".join(platform.python_version_tuple()[:2]), "sys_platform": sys.platform}}))`
)

// The .env syntax of python-dotenv, which pipenv uses.
var (
	pipenvDotenvKeyRegex      = regexp.MustCompile(`^(?:export[^\S\r\n]+)?(?:'([^']+)'|([^'=#\s][^=#\s]*))[^\S\r\n]*=`)
	pipenvDotenvCommentRegex  = regexp.MustCompile(`\s+#.*`)
	pipenvDotenvQuotedRegex   = regexp.MustCompile(`(?s)^(?:'((?:\\.|[^'\\])*)'|"((?:\\.|[^"\\])*)")[^\S\r\n]*(?:#[^\r\n]*)?(?:\r?\n|$)`)
	pipenvDotenvVariableRegex = regexp.MustCompile(`\$\{([^}:]*)(?::-([^}]*))?\}`)

	pipenvDotenvSingleQuoteEscapes = strings.NewReplacer(`\\`, `\`, `\'`, `'`)
	pipenvDotenvDoubleQuoteEscapes = strings.NewReplacer(`\\`, `\`, `\'`, `'`, `\"`, `"`,
		`\a`, "\a", `\b`, "\b", `\f`, "\f", `\n`, "\n", `\r`, "\r", `\t`, "\t", `\v`, "\v")
)

// pipenvLockSection is a Pipfile.lock section and its pipenv category.
type pipenvLockSection struct {
	name     string
	category string
}

// pipenvLockSections are the sections curation audits.
var pipenvLockSections = []pipenvLockSection{
	{name: "default", category: "packages"},
	{name: "develop", category: "dev-packages"},
}

// pipenvDirectSourceKeys mark packages that don't come from an index: git, local path or file URL.
var pipenvDirectSourceKeys = []string{"git", "hg", "svn", "bzr", "path", "file", "url", "editable"}

// pipenvCommand runs pipenv with the given arguments.
type pipenvCommand func(args ...string) error

// pipenvLock is a Pipfile.lock. It's generic JSON, so unknown fields are kept.
type pipenvLock map[string]any

func (lock pipenvLock) section(name string) map[string]any {
	entries, _ := lock[name].(map[string]any)
	return entries
}

func (lock pipenvLock) addEntry(section, name string, entry map[string]any) {
	entries := lock.section(section)
	if entries == nil {
		entries = map[string]any{}
		lock[section] = entries
	}
	entries[name] = entry
}

func (lock pipenvLock) isEmpty() bool {
	for _, section := range pipenvLockSections {
		if len(lock.section(section.name)) > 0 {
			return false
		}
	}
	return true
}

// runPipenvCurationDryRun resolves the locked packages through curation, without installing them.
// It writes pip's report, which the dependency tree is built from.
func runPipenvCurationDryRun(run pipenvCommand, lockUpToDate bool, curationURL string) (err error) {
	if !lockUpToDate {
		log.Debug("Pipfile.lock is missing or out of date, so it is locked again for the audit. The audited versions may differ from your Pipfile.lock.")
		if err = run("lock"); err != nil {
			return err
		}
	}
	if err = removePipenvPylock(); err != nil {
		return err
	}
	userLock, err := readPipenvLock(pipfileLockFile)
	if err != nil {
		return err
	}
	if !lockUpToDate {
		if err = run("verify"); err != nil {
			return errorutils.CheckErrorf("pipenv: Pipfile.lock is still out of date after 'pipenv lock' completed successfully: %s", err.Error())
		}
	}
	report, err := syncPipenvLockDryRun(run, userLock, curationURL)
	if err != nil {
		return err
	}
	if err = checkPipenvReportCoversLock(userLock, report); err != nil {
		return err
	}
	// Restore the user's lock: its hashes are used to find the download URLs.
	if err = writePipenvLock(pipfileLockFile, userLock); err != nil {
		return err
	}
	return writePipReport(report)
}

// isPipenvLockUpToDate tells if Pipfile.lock exists and matches the Pipfile.
func isPipenvLockUpToDate(run pipenvCommand) (bool, error) {
	exists, err := fileutils.IsFileExists(pipfileLockFile, false)
	if err != nil || !exists {
		return false, err
	}
	if err = removePipenvPylock(); err != nil {
		return false, err
	}
	return run("verify") == nil, nil
}

// removePipenvPylock removes pylock.toml from the temp copy, so pipenv uses Pipfile.lock.
// It runs again after 'pipenv lock', which can create it.
func removePipenvPylock() error {
	pylocks, err := filepath.Glob(pipenvPylockPattern)
	if err != nil {
		return errorutils.CheckError(err)
	}
	for _, pylock := range pylocks {
		if err = os.Remove(pylock); err != nil {
			return errorutils.CheckError(err)
		}
	}
	return nil
}

func readPipenvLock(lockPath string) (pipenvLock, error) {
	content, err := os.ReadFile(lockPath) // #nosec G304 -- Pipfile.lock of jf's temp copy of the project
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errorutils.CheckErrorf("pipenv: %s is unexpectedly missing after 'pipenv lock' completed successfully", lockPath)
		}
		return nil, errorutils.CheckError(err)
	}
	lock := pipenvLock{}
	if err = json.Unmarshal(content, &lock); err != nil {
		return nil, fmt.Errorf("failed to parse Pipfile.lock: %w", err)
	}
	return lock, nil
}

// buildPipenvCurationLocks copies the user's lock with curation as the only source, and no hashes or index names.
// Git and local packages get their own lock, as pipenv 2023.x ignores the others when they are mixed.
func buildPipenvCurationLocks(userLock pipenvLock, curationURL string, verifySSL bool) (indexLock, directLock pipenvLock) {
	indexLock = pipenvLock{pipenvLockMetaKey: pipenvCurationLockMeta(userLock, curationURL, verifySSL)}
	directLock = pipenvLock{pipenvLockMetaKey: pipenvCurationLockMeta(userLock, curationURL, verifySSL)}
	for _, section := range pipenvLockSections {
		for name, value := range userLock.section(section.name) {
			entry, _ := value.(map[string]any)
			cleaned := make(map[string]any, len(entry))
			for key, field := range entry {
				if key != "hashes" && key != "index" {
					cleaned[key] = field
				}
			}
			if isPipenvDirectEntry(entry) {
				directLock.addEntry(section.name, name, cleaned)
			} else {
				indexLock.addEntry(section.name, name, cleaned)
			}
		}
	}
	return
}

// pipenvCurationLockMeta returns the lock's '_meta' with curation as the only source.
func pipenvCurationLockMeta(userLock pipenvLock, curationURL string, verifySSL bool) map[string]any {
	meta := map[string]any{}
	userMeta, _ := userLock[pipenvLockMetaKey].(map[string]any)
	for key, value := range userMeta {
		meta[key] = value
	}
	meta["sources"] = []any{map[string]any{"name": pipenvCurationSourceName, "url": curationURL, "verify_ssl": verifySSL}}
	return meta
}

// pipenvCurationVerifySSL tells if curation's certificate is checked.
// As in pipenv, it isn't if any Pipfile source on the same host has verify_ssl = false.
func pipenvCurationVerifySSL(pipfilePath, curationURL string) (bool, error) {
	var cfg pipfileConfig
	if _, err := toml.DecodeFile(pipfilePath, &cfg); err != nil {
		return false, errorutils.CheckError(err)
	}
	curation, err := url.Parse(curationURL)
	if err != nil {
		// The error can have the login of the URL.
		return false, errorutils.CheckErrorf("pipenv: the curation URL isn't valid")
	}
	for _, source := range cfg.Sources {
		if source.VerifySSL == nil || *source.VerifySSL {
			continue
		}
		if sourceURL, err := url.Parse(source.URL); err == nil && strings.EqualFold(sourceURL.Host, curation.Host) {
			return false, nil
		}
	}
	return true, nil
}

func isPipenvDirectEntry(entry map[string]any) bool {
	for _, key := range pipenvDirectSourceKeys {
		if _, present := entry[key]; present {
			return true
		}
	}
	return false
}

// syncPipenvLockDryRun runs a 'pipenv sync' dry run for each lock and category, and merges the reports.
func syncPipenvLockDryRun(run pipenvCommand, userLock pipenvLock, curationURL string) (*pypiReport, error) {
	verifySSL, err := pipenvCurationVerifySSL(pipfileFile, curationURL)
	if err != nil {
		return nil, err
	}
	getenv, err := pipenvProjectGetenv(".")
	if err != nil {
		return nil, err
	}
	indexLock, directLock := buildPipenvCurationLocks(userLock, curationURL, verifySSL)
	merged := &pypiReport{}
	seen := map[string]bool{}
	for lockIndex, lock := range []pipenvLock{indexLock, directLock} {
		if lock.isEmpty() {
			continue
		}
		if err := writePipenvLock(pipfileLockFile, lock); err != nil {
			return nil, err
		}
		for _, section := range pipenvLockSections {
			if len(lock.section(section.name)) == 0 {
				continue
			}
			// Use a relative path: pipenv splits --extra-pip-args on spaces.
			reportFile := fmt.Sprintf("%s-%d-%s.json", pipenvReportFilePrefix, lockIndex, section.name)
			// The project can have a file with this name, so remove it: only this sync's report counts.
			if err := os.RemoveAll(reportFile); err != nil {
				return nil, errorutils.CheckError(err)
			}
			if err := run("sync", "--categories", section.category, "--extra-pip-args="+pipenvDryRunPipArgs(reportFile, getenv)); err != nil {
				return nil, err
			}
			report, err := readPipenvSyncReport(reportFile, lock.section(section.name))
			if err != nil {
				return nil, err
			}
			mergePipReport(merged, report, seen)
		}
	}
	return merged, nil
}

// pipenvDryRunPipArgs returns the user's PIPENV_EXTRA_PIP_ARGS, from .env or the shell, plus the dry run arguments.
// --ignore-installed reports packages that are already in the venv too, and --no-cache-dir overrides a user's --cache-dir.
// --src keeps git checkouts in jf's temp dir. It must be one word, as pipenv drops a repeated '--src'.
func pipenvDryRunPipArgs(reportFile string, getenv func(name string) string) string {
	args := append(strings.Fields(getenv("PIPENV_EXTRA_PIP_ARGS")), curationPipMetadataOnlyArgs...)
	return strings.Join(append(args, "--src="+pipenvSrcDirName, "--ignore-installed", "--report", reportFile), " ")
}

func writePipenvLock(lockPath string, lock pipenvLock) error {
	content, err := json.MarshalIndent(lock, "", "    ")
	if err != nil {
		return errorutils.CheckError(err)
	}
	// The copy of a read-only Pipfile.lock is read-only too, so make it writable first.
	if err = os.Chmod(lockPath, 0600); err != nil && !os.IsNotExist(err) { // #nosec G703 -- jf's temp working dir
		return errorutils.CheckError(err)
	}
	// Only the user can read it, as the source URL has credentials.
	return errorutils.CheckError(writePrivatePipfile(lockPath, content))
}

// readPipenvSyncReport reads the report of a synced section, and adds locked packages the scan's venv already has.
// pipenv doesn't pass those to pip, and newer pipenv also skips the ones their markers exclude.
func readPipenvSyncReport(reportFile string, section map[string]any) (*pypiReport, error) {
	report := &pypiReport{}
	content, err := os.ReadFile(reportFile) // #nosec G304 -- pip report written in jf's temp working dir
	noReport := os.IsNotExist(err)
	if err != nil && !noReport {
		return nil, errorutils.CheckError(err)
	}
	if !noReport {
		if err = json.Unmarshal(content, report); err != nil {
			return nil, errorutils.CheckError(err)
		}
		if len(missingPipenvPackages(section, report, false)) == 0 {
			return report, nil
		}
	}
	venvReport, err := readPipenvVenvReport()
	if err != nil {
		log.Debug("Pipenv: couldn't read the packages of the scan's virtual environment:", err.Error())
	} else {
		if noReport {
			report.Environment = venvReport.Environment
		}
		addInstalledPipenvPackages(report, section, venvReport)
	}
	if noReport && len(missingPipenvPackages(section, report, true)) > 0 {
		// pipenv can succeed even when pip failed, e.g. on a dropped connection.
		return nil, errorutils.CheckErrorf("pipenv: 'pipenv sync' ended without a pip report")
	}
	return report, nil
}

// readPipenvVenvReport returns the marker values and installed packages of the scan's venv.
func readPipenvVenvReport() (*pypiReport, error) {
	for _, venv := range []string{filepath.Join(pipenvVenvsDirName, "*"), pipenvProjectVenvName} {
		for _, python := range []string{filepath.Join(venv, "bin", "python"), filepath.Join(venv, "Scripts", "python.exe")} {
			matches, err := filepath.Glob(python)
			if err != nil {
				return nil, errorutils.CheckError(err)
			}
			if len(matches) == 0 {
				continue
			}
			pythonPath, err := filepath.Abs(matches[0])
			if err != nil {
				return nil, errorutils.CheckError(err)
			}
			// -I: don't import modules from the project's folder.
			output, err := executeCommandSanitized(pythonPath, []string{"-I", "-c", pipenvVenvReportScript}, "")
			if err != nil {
				return nil, err
			}
			report := &pypiReport{}
			return report, errorutils.CheckError(json.Unmarshal([]byte(output), report))
		}
	}
	return nil, errorutils.CheckErrorf("pipenv: the scan's virtual environment wasn't found")
}

// addInstalledPipenvPackages adds the section's packages that the venv has in the locked version, e.g. pip.
func addInstalledPipenvPackages(report *pypiReport, section map[string]any, venvReport *pypiReport) {
	for _, name := range missingPipenvPackages(section, report, false) {
		entry, _ := section[name].(map[string]any)
		for _, installed := range venvReport.Install {
			if NormalizePypiName(installed.MetaData.Name) == NormalizePypiName(name) && entry["version"] == "=="+installed.MetaData.Version {
				installed.Requested = true
				report.Install = append(report.Install, installed)
				break
			}
		}
	}
}

// missingPipenvPackages returns the section's packages that aren't in the report, sorted.
// Packages excluded by their markers (e.g. Windows only) don't count.
func missingPipenvPackages(section map[string]any, report *pypiReport, includeDirect bool) (missing []string) {
	resolved := map[string]bool{}
	for _, info := range report.Install {
		resolved[NormalizePypiName(info.MetaData.Name)] = true
	}
	for name, value := range section {
		entry, _ := value.(map[string]any)
		// Git and local packages can have another name in the report, and curation doesn't check them.
		if resolved[NormalizePypiName(name)] || (!includeDirect && isPipenvDirectEntry(entry)) || isPipenvEntryExcluded(entry, report.Environment) {
			continue
		}
		missing = append(missing, name)
	}
	slices.Sort(missing)
	return
}

// isPipenvEntryExcluded tells if the package's markers exclude it here, e.g. a Windows only package on Linux.
func isPipenvEntryExcluded(entry map[string]any, environment map[string]string) bool {
	markers, _ := entry["markers"].(string)
	if markers == "" {
		return false
	}
	applies, err := evaluateMarker(markers, environment, "")
	return err == nil && !applies
}

// mergePipReport adds the report's packages to merged, without duplicates.
func mergePipReport(merged, report *pypiReport, seen map[string]bool) {
	if merged.Environment == nil {
		merged.Environment = report.Environment
	}
	for _, info := range report.Install {
		// Download URLs use the normalized name, e.g. 'ruamel-yaml' for 'ruamel.yaml'.
		info.MetaData.Name = NormalizePypiName(info.MetaData.Name)
		if info.MetaData.Name == "" || seen[info.graphKey()] {
			continue
		}
		seen[info.graphKey()] = true
		merged.Install = append(merged.Install, info)
	}
}

// checkPipenvReportCoversLock fails if a locked package is missing from pip's report, as it wasn't audited.
func checkPipenvReportCoversLock(userLock pipenvLock, report *pypiReport) error {
	var missing []string
	for _, section := range pipenvLockSections {
		missing = append(missing, missingPipenvPackages(userLock.section(section.name), report, false)...)
	}
	if len(missing) == 0 {
		return nil
	}
	slices.Sort(missing)
	return errorutils.CheckErrorf("pipenv: locked packages missing from the resolved dependencies: %s", strings.Join(missing, ", "))
}

func writePipReport(report *pypiReport) error {
	content, err := json.Marshal(report)
	if err != nil {
		return errorutils.CheckError(err)
	}
	return errorutils.CheckError(os.WriteFile(pythonReportFile, content, 0600)) // #nosec G703 -- jf's temp working dir
}

// getPipenvCurationDependencies builds the dependency tree from the dry run report.
func getPipenvCurationDependencies() (dependenciesGraph map[string][]string, directDependencies []string, err error) {
	report, err := readPipReportIfExists()
	if err != nil {
		return nil, nil, err
	}
	_, dependenciesGraph, directDependencies = buildPipDependencyGraphFromReport(report, false)
	// Sort by package name, as 'pipenv graph' does.
	for _, dependencies := range dependenciesGraph {
		slices.SortFunc(dependencies, func(a, b string) int {
			aName, _, _ := strings.Cut(a, ":")
			bName, _, _ := strings.Cut(b, ":")
			return strings.Compare(aName, bName)
		})
	}
	return
}

// keepPipenvUserPython makes the scan use the same Python as the user's venv, as packages can depend on it.
// The user's venv itself isn't used. A PIPENV_PYTHON set by the user is kept.
func keepPipenvUserPython(projectDir string) (restore func() error, err error) {
	getenv, err := pipenvProjectGetenv(projectDir)
	if err != nil {
		return nil, err
	}
	environment := map[string]string{}
	if python := getenv(pipenvPythonEnv); python == "" {
		// Pipenv uses an existing venv even if the Pipfile requires another Python, so this must win over the Pipfile.
		if userPython := pipenvUserPython(projectDir); userPython != "" {
			environment[pipenvPythonEnv] = userPython
		}
	} else if isRelativePythonPath(python) {
		// A relative path starts at the project's folder, and .venv isn't in jf's temp dir.
		environment[pipenvPythonEnv] = filepath.Join(projectDir, python)
	}
	return setEnvWithRestore(environment)
}

// pipenvProjectGetenv returns a getenv with the values pipenv sees in the project: .env wins over the shell.
func pipenvProjectGetenv(projectDir string) (getenv func(name string) string, err error) {
	dotenv, err := loadPipenvDotenv(filepath.Join(projectDir, pipfileFile))
	if err != nil {
		return nil, err
	}
	return func(name string) string {
		if value, ok := dotenv[name]; ok {
			return value
		}
		return os.Getenv(name)
	}, nil
}

// isRelativePythonPath tells if PIPENV_PYTHON is a relative path, not a version or a name like python3.12.
func isRelativePythonPath(python string) bool {
	return strings.ContainsAny(python, `/\`) && !filepath.IsAbs(python) && !strings.HasPrefix(python, "~")
}

// pipenvUserPython returns the Python of the active venv, else of the project's .venv, else of the venv pipenv
// created for the project, or "" if there is none.
func pipenvUserPython(projectDir string) string {
	var venvs []string
	if !isPipenvEnvEnabled("PIPENV_ACTIVE") && !isPipenvEnvEnabled("PIPENV_IGNORE_VIRTUALENVS") {
		venvs = append(venvs, os.Getenv("VIRTUAL_ENV"))
	}
	projectVenv := filepath.Join(projectDir, pipenvProjectVenvName)
	if content, err := os.ReadFile(projectVenv); err == nil { // #nosec G304 -- the project's .venv file
		projectVenv = strings.TrimSpace(string(content))
		if !strings.ContainsAny(projectVenv, `/\`) {
			// A venv name, not a path: it can't be found from jf's temp dir.
			projectVenv = ""
		} else if !filepath.IsAbs(projectVenv) {
			projectVenv = filepath.Join(projectDir, projectVenv)
		}
	}
	for _, venv := range append(venvs, projectVenv) {
		if python := venvPython(venv); python != "" {
			return python
		}
	}
	return venvPython(pipenvManagedVenv(projectDir))
}

// venvPython returns the venv's Python, or "" if it isn't there.
func venvPython(venv string) string {
	if venv == "" {
		return ""
	}
	for _, python := range []string{filepath.Join(venv, "bin", "python"), filepath.Join(venv, "Scripts", "python.exe")} {
		if exists, err := fileutils.IsFileExists(python, false); err == nil && exists {
			return python
		}
	}
	return ""
}

// pipenvManagedVenv asks pipenv for the project's venv, or returns "" if there is none.
func pipenvManagedVenv(projectDir string) string {
	// 'pipenv --venv' creates the folder of its venvs if it's missing, so don't run it then.
	getenv, err := pipenvProjectGetenv(projectDir)
	if err != nil {
		return ""
	}
	if exists, err := fileutils.IsDirExists(pipenvVenvsHome(getenv), false); err != nil || !exists {
		return ""
	}
	cmd := exec.Command("pipenv", "--venv")
	cmd.Dir = projectDir
	// The rest of the scan ignores PIPENV_PIPFILE too.
	cmd.Env = slices.DeleteFunc(os.Environ(), func(entry string) bool { return strings.HasPrefix(entry, "PIPENV_PIPFILE=") })
	output, err := cmd.Output()
	if err != nil {
		log.Debug("Pipenv: the project has no virtual environment, so pipenv's default Python is used")
		return ""
	}
	return strings.TrimSpace(string(output))
}

// pipenvVenvsHome returns the folder where pipenv keeps the user's venvs.
func pipenvVenvsHome(getenv func(name string) string) string {
	venvsHome := os.Expand(getenv("WORKON_HOME"), getenv)
	if venvsHome == "" {
		dataHome := getenv("XDG_DATA_HOME")
		if dataHome == "" {
			dataHome = filepath.Join("~", ".local", "share")
		}
		venvsHome = filepath.Join(dataHome, "virtualenvs")
		if runtime.GOOS == "windows" {
			venvsHome = filepath.Join("~", ".virtualenvs")
		}
	}
	if rest, isHome := strings.CutPrefix(venvsHome, "~"); isHome {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		venvsHome = home + rest
	}
	return venvsHome
}

func isPipenvEnvEnabled(name string) bool {
	return !slices.Contains([]string{"", "0", "false", "no", "off"}, strings.ToLower(os.Getenv(name)))
}

// isolatePipenvEnvironment makes pipenv write everything (venv, caches, temp files) inside jf's temp dir.
// The .env variables are added here, as pipenv loading .env itself would override these settings.
func isolatePipenvEnvironment(environment []string) ([]string, error) {
	dotenv, err := loadPipenvDotenv(pipfileFile)
	if err != nil {
		return nil, err
	}
	for name, value := range dotenv {
		if name == pipenvPythonEnv && isRelativePythonPath(value) {
			// keepPipenvUserPython already set the full path.
			continue
		}
		if !slices.Contains([]string{"PIPENV_PIPFILE", "PIPENV_SKIP_LOCK", "PIPENV_IGNORE_PIPFILE"}, strings.ToUpper(name)) {
			// The last value wins, so .env overrides the shell, as in pipenv.
			environment = append(environment, name+"="+value)
		}
	}
	pipEnv, err := getCurationPipEnv()
	if err != nil {
		return nil, err
	}
	cacheDir, err := filepath.Abs(pipenvCurationCacheDirName)
	if err != nil {
		return nil, errorutils.CheckError(err)
	}
	venvsDir, err := filepath.Abs(pipenvVenvsDirName)
	if err != nil {
		return nil, errorutils.CheckError(err)
	}
	linkGitCache(cacheDir)
	set := append([]string{
		"WORKON_HOME=" + venvsDir,
		"PIPENV_IGNORE_VIRTUALENVS=1",
		"PIPENV_DONT_LOAD_ENV=1",
		"PIPENV_CACHE_DIR=" + cacheDir,
		// Move pip's default cache dir, where pipenv ignores PIP_NO_CACHE_DIR.
		// The first is for Linux/macOS, the second for Windows.
		"XDG_CACHE_HOME=" + cacheDir,
		"WIN_PD_OVERRIDE_LOCAL_APPDATA=" + cacheDir,
	}, pipEnv...)
	if slices.ContainsFunc(environment, func(entry string) bool { return strings.HasPrefix(entry, pythonPycachePrefixEnv+"=") }) {
		set = append(set, pythonPycachePrefixEnv+"="+filepath.Join(cacheDir, "pycache"))
	}
	// With PIPENV_QUIET, older pipenv versions don't write the lock.
	removed := []string{"PIPENV_QUIET", "PIPENV_ACTIVE", "VIRTUAL_ENV", "PIPENV_CUSTOM_VENV_NAME", "VIRTUALENV_APP_DATA", "PIP_SRC", "PIP_SRC_DIR"}
	for _, entry := range set {
		name, _, _ := strings.Cut(entry, "=")
		removed = append(removed, name)
	}
	isolated := slices.DeleteFunc(withoutPipInstallLocationEnv(environment), func(entry string) bool {
		name, _, _ := strings.Cut(entry, "=")
		return slices.ContainsFunc(removed, func(removedName string) bool { return strings.EqualFold(removedName, name) })
	})
	return append(isolated, set...), nil
}

// loadPipenvDotenv reads the project's .env file the way pipenv does, so pipenv gets the same values.
func loadPipenvDotenv(pipfilePath string) (map[string]string, error) {
	envPath := pipenvDotenvPath(pipfilePath)
	if envPath == "" {
		return nil, nil
	}
	content, err := os.ReadFile(envPath) // #nosec G304 G703 -- Pipenv supports a user-selected dotenv path
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, errorutils.CheckError(err)
	}
	return parsePipenvDotenv(string(content)), nil
}

// parsePipenvDotenv parses .env with the rules of python-dotenv, which pipenv uses.
// For example, '#' starts a comment only after a space, and $NAME isn't replaced, only ${NAME}.
func parsePipenvDotenv(content string) map[string]string {
	environment := map[string]string{}
	content = strings.TrimPrefix(content, "\ufeff")
	for content = strings.TrimSpace(content); content != ""; content = strings.TrimSpace(content) {
		line, rest, _ := strings.Cut(content, "\n")
		key := pipenvDotenvKeyRegex.FindStringSubmatch(line)
		if key == nil {
			// A comment, a name without a value, or an invalid line.
			content = rest
			continue
		}
		value := strings.TrimSpace(pipenvDotenvCommentRegex.ReplaceAllString(line[len(key[0]):], ""))
		if strings.HasPrefix(value, "'") || strings.HasPrefix(value, `"`) {
			// A quoted value can have several lines.
			afterKey := strings.TrimSpace(content[len(key[0]):])
			quoted := pipenvDotenvQuotedRegex.FindStringSubmatch(afterKey)
			if quoted == nil {
				content = rest
				continue
			}
			rest = afterKey[len(quoted[0]):]
			value = pipenvDotenvSingleQuoteEscapes.Replace(quoted[1]) + pipenvDotenvDoubleQuoteEscapes.Replace(quoted[2])
		}
		environment[key[1]+key[2]] = expandPipenvDotenvValue(value, environment)
		content = rest
	}
	return environment
}

// expandPipenvDotenvValue replaces ${NAME} and ${NAME:-default}. Earlier .env values win over the shell's.
func expandPipenvDotenvValue(value string, environment map[string]string) string {
	return pipenvDotenvVariableRegex.ReplaceAllStringFunc(value, func(variable string) string {
		match := pipenvDotenvVariableRegex.FindStringSubmatch(variable)
		if fromDotenv, ok := environment[match[1]]; ok {
			return fromDotenv
		}
		if fromShell, ok := os.LookupEnv(match[1]); ok {
			return fromShell
		}
		return match[2]
	})
}

// linkGitCache links the user's git cache into cacheDir, as XDG_CACHE_HOME moves it.
// Private git packages can need the logins saved there.
func linkGitCache(cacheDir string) {
	userCacheDir := os.Getenv("XDG_CACHE_HOME")
	if userCacheDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return
		}
		userCacheDir = filepath.Join(home, ".cache")
	}
	gitCacheDir := filepath.Join(userCacheDir, "git")
	if _, err := os.Stat(gitCacheDir); err != nil { // #nosec G703 -- the user's own git cache dir, only checked here
		return
	}
	err := os.MkdirAll(cacheDir, 0o700)
	if err == nil {
		err = os.Symlink(gitCacheDir, filepath.Join(cacheDir, "git"))
	}
	if err != nil && !errors.Is(err, os.ErrExist) {
		log.Debug("Pipenv: git's cached logins aren't available for the audit:", err.Error())
	}
}

// Execute virtualenv command: "virtualenv venvdir" / "python3 -m venv venvdir" and set path
func SetPipVirtualEnvPath() (restoreEnv func() error, err error) {
	return setPipVirtualEnvPath(nil)
}

// setPipVirtualEnvPath creates the venv with venvEnv added to the environment (e.g. curation's temp and cache dirs).
func setPipVirtualEnvPath(venvEnv []string) (restoreEnv func() error, err error) {
	restoreEnv = func() error {
		return nil
	}
	venvdirName := "venvdir"
	var cmdArgs []string
	pythonPath, windowsPyArg := pythonutils.GetPython3Executable(true)
	if windowsPyArg != "" {
		// Add '-3' arg for windows 'py -3' command
		cmdArgs = append(cmdArgs, windowsPyArg)
	}
	cmdArgs = append(cmdArgs, "-m", "venv", venvdirName)
	_, err = executeCommandWithEnv(venvEnv, pythonPath, cmdArgs...)
	if err != nil {
		// Failed running 'python -m venv', trying to run 'virtualenv'
		log.Debug("Failed running python venv:", err.Error())
		_, err = executeCommandWithEnv(venvEnv, "virtualenv", "-p", pythonPath, venvdirName)
		if err != nil {
			return
		}
	}

	// Keep original value of 'PATH'.
	origPathValue := os.Getenv("PATH")
	venvPath, err := filepath.Abs(venvdirName)
	if err != nil {
		return
	}
	var venvBinPath string
	if runtime.GOOS == "windows" {
		venvBinPath = filepath.Join(venvPath, "Scripts")
	} else {
		venvBinPath = filepath.Join(venvPath, "bin")
	}
	err = os.Setenv("PATH", fmt.Sprintf("%s%c%s", venvBinPath, os.PathListSeparator, origPathValue))
	if err != nil {
		return
	}
	restoreEnv = func() error {
		return os.Setenv("PATH", origPathValue)
	}
	return
}

func populatePythonDependencyTree(currNode *clientutils.GraphNode, dependenciesGraph map[string][]string, uniqueDepsSet *datastructures.Set[string]) {
	if currNode.NodeHasLoop() {
		return
	}
	uniqueDepsSet.Add(currNode.Id)
	currDepChildren := dependenciesGraph[strings.TrimPrefix(currNode.Id, PythonPackageTypeIdentifier)]
	// Recursively create & append all node's dependencies.
	for _, dependency := range currDepChildren {
		childNode := &clientutils.GraphNode{
			Id:     PythonPackageTypeIdentifier + dependency,
			Nodes:  []*clientutils.GraphNode{},
			Parent: currNode,
		}
		currNode.Nodes = append(currNode.Nodes, childNode)
		populatePythonDependencyTree(childNode, dependenciesGraph, uniqueDepsSet)
	}
}
