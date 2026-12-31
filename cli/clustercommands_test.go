package cli

import (
	"bytes"
	"errors"
	"github.com/jfrog/jfrog-client-go/utils/log"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/jfrog/jfrog-cli-core/v2/plugins/components"
	clusterScanDocs "github.com/jfrog/jfrog-cli-security/cli/docs/cluster/scan"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type countingTransport struct{ hits atomic.Int32 }

func (c *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	c.hits.Add(1)
	return nil, errors.New("network call is not allowed in this test")
}

// runClusterApp runs the real flag parser of the cluster namespace. Every outbound HTTP request made through
// the default transport is counted.
func runClusterApp(t *testing.T, args ...string) (requests int32, err error) {
	counter := &countingTransport{}
	origin := http.DefaultTransport
	http.DefaultTransport = counter
	defer func() { http.DefaultTransport = origin }()
	app, err := components.ConvertApp(GetJfrogCliSecurityApp())
	require.NoError(t, err)
	err = app.Run(append([]string{"jf", "cluster", "scan"}, args...))
	return counter.hits.Load(), err
}

// The connection flags the integration suite (and any other command) passes must be defined.
func TestClusterScanAcceptsConnectionFlags(t *testing.T) {
	_, err := runClusterApp(t, "--url=http://localhost:1/", "--access-token=x", "--user=u", "--password=p", "--xray-url=http://localhost:1/xray/", "--insecure-tls", "--analyzer-manager-path=/some/analyzerManager", "--cbom", "--format=xml")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "flag provided but not defined")
	assert.Contains(t, err.Error(), "table, simple-json", "parsing got past the flags to the validation")
}

func TestClusterScanFlagValidation(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{name: "unknown flag", args: []string{"--cbom", "--repo=my-repo"}, wantErr: "flag provided but not defined"},
		{name: "unknown format value", args: []string{"--cbom", "--format=xml"}, wantErr: "table, simple-json"},
		{name: "format value is case sensitive", args: []string{"--cbom", "--format=JSON"}, wantErr: "invalid value for --format"},
		{name: "missing cbom", args: []string{}, wantErr: "--cbom"},
		{name: "include with context", args: []string{"--cbom", "--include=prod", "--context=a"}, wantErr: "--include selects among all the contexts"},
		{name: "exclude without all-contexts", args: []string{"--cbom", "--exclude=prod"}, wantErr: "--all-contexts or --include"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hits, err := runClusterApp(t, tt.args...)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
			assert.Zero(t, hits, "no network call is allowed")
		})
	}
}

func TestClusterNamespaceIsHidden(t *testing.T) {
	app := GetJfrogCliSecurityApp()
	for _, ns := range app.Subcommands {
		if ns.Name == "cluster" {
			assert.True(t, ns.Hidden)
			require.Len(t, ns.Commands, 1)
			assert.Equal(t, "scan", ns.Commands[0].Name)
			return
		}
	}
	t.Fatal("cluster namespace not found")
}

// captureStdout returns what fn writes to os.Stdout.
func captureStdout(t *testing.T, fn func()) string {
	r, w, err := os.Pipe()
	require.NoError(t, err)
	orig := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() {
		data, _ := io.ReadAll(r)
		done <- string(data)
	}()
	fn()
	os.Stdout = orig
	require.NoError(t, w.Close())
	return <-done
}

func TestClusterScanValidationErrorPrintsHelpAndIsLoggedOnce(t *testing.T) {
	logs := &bytes.Buffer{}
	prev := log.GetLogger()
	log.SetLogger(log.NewLogger(log.DEBUG, logs))
	defer log.SetLogger(prev)

	var err error
	out := captureStdout(t, func() { _, err = runClusterApp(t, "--cbom", "--exclude=prod") })
	require.Error(t, err)
	assert.Contains(t, out, "--cbom", "the command help is printed on a validation error")
	assert.Contains(t, out, "USAGE")
	// The caller prints the returned error; the action must not also log it.
	assert.NotContains(t, logs.String(), "--exclude")
}

func TestClusterScanFormatFlagIsParsed(t *testing.T) {
	// The flag is defined, documented in the command help, and reaches the params.
	var cmd components.Command
	for _, ns := range GetJfrogCliSecurityApp().Subcommands {
		if ns.Name == "cluster" {
			cmd = ns.Commands[0]
		}
	}
	var found bool
	for _, f := range cmd.Flags {
		found = found || f.GetName() == "format"
	}
	assert.True(t, found, "--format is a flag of jf cluster scan")
	assert.Contains(t, clusterScanDocs.GetAIDescription(), "--format simple-json")
}

func TestAbsoluteAnalyzerManagerPath(t *testing.T) {
	assert.Equal(t, "", absoluteAnalyzerManagerPath(""))
	wd, err := os.Getwd()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(wd, "analyzerManager"), absoluteAnalyzerManagerPath("analyzerManager"))
	assert.Equal(t, filepath.Join(wd, "analyzerManager"), absoluteAnalyzerManagerPath("./analyzerManager"))
	abs := filepath.Join(wd, "x", "analyzerManager")
	assert.Equal(t, abs, absoluteAnalyzerManagerPath(abs))
}
