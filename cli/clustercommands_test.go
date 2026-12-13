package cli

import (
	"errors"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/jfrog/jfrog-cli-core/v2/plugins/components"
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

func TestClusterScanFlagValidation(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{name: "unknown flag", args: []string{"--cbom", "--repo=my-repo"}, wantErr: "flag provided but not defined"},
		{name: "unknown format flag", args: []string{"--cbom", "--format=json"}, wantErr: "flag provided but not defined"},
		{name: "missing cbom", args: []string{}, wantErr: "--cbom"},
		{name: "include without all-contexts", args: []string{"--cbom", "--include=prod"}, wantErr: "--all-contexts"},
		{name: "exclude without all-contexts", args: []string{"--cbom", "--exclude=prod"}, wantErr: "--all-contexts"},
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
