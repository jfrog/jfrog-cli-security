package cluster

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParamsValidate(t *testing.T) {
	tests := []struct {
		name    string
		params  Params
		wantErr string
	}{
		{name: "minimal", params: Params{Cbom: true}},
		{name: "missing cbom", params: Params{}, wantErr: "--cbom"},
		{name: "include without all-contexts", params: Params{Cbom: true, Include: []string{"prod"}}, wantErr: "--all-contexts"},
		{name: "exclude without all-contexts", params: Params{Cbom: true, Exclude: []string{"prod"}}, wantErr: "--all-contexts"},
		{name: "include with all-contexts", params: Params{Cbom: true, AllContexts: true, Include: []string{"prod"}, Exclude: []string{"prod-2"}}},
		{name: "context and all-contexts", params: Params{Cbom: true, AllContexts: true, Context: "a"}, wantErr: "cannot be used together"},
		{name: "bad jobs", params: Params{Cbom: true, Jobs: "zero"}, wantErr: "--jobs"},
		{name: "zero jobs", params: Params{Cbom: true, Jobs: "0"}, wantErr: "--jobs"},
		{name: "jobs without all-contexts", params: Params{Cbom: true, Jobs: "2"}, wantErr: "--jobs can be used only together with --all-contexts"},
		{name: "jobs with all-contexts", params: Params{Cbom: true, AllContexts: true, Jobs: "2"}},
		{name: "api-server with all-contexts", params: Params{Cbom: true, AllContexts: true, APIServer: "https://k"}, wantErr: "--api-server"},
		{name: "api-server alone", params: Params{Cbom: true, APIServer: "https://k"}},
		{name: "bad cluster-timeout", params: Params{Cbom: true, ClusterTimeout: "abc"}, wantErr: "--cluster-timeout"},
		{name: "zero cluster-timeout", params: Params{Cbom: true, ClusterTimeout: "0"}, wantErr: "--cluster-timeout"},
		{name: "good cluster-timeout", params: Params{Cbom: true, ClusterTimeout: "30"}},
		{name: "negative probe-timeout", params: Params{Cbom: true, ProbeTimeout: "-1"}, wantErr: "--probe-timeout"},
		{name: "good probe-timeout", params: Params{Cbom: true, ProbeTimeout: "5"}},
		{name: "good max-probe-targets", params: Params{Cbom: true, MaxProbeTargets: "500"}},
		{name: "max-probe-targets limit", params: Params{Cbom: true, MaxProbeTargets: "100000"}},
		{name: "max-probe-targets too big", params: Params{Cbom: true, MaxProbeTargets: "100001"}, wantErr: "--max-probe-targets"},
		{name: "zero max-probe-targets means no cap", params: Params{Cbom: true, MaxProbeTargets: "0"}},
		{name: "negative max-probe-targets", params: Params{Cbom: true, MaxProbeTargets: "-1"}, wantErr: "--max-probe-targets"},
		{name: "bad max-probe-targets", params: Params{Cbom: true, MaxProbeTargets: "many"}, wantErr: "--max-probe-targets"},
		{name: "eks flags on one cluster", params: Params{Cbom: true, EKSCluster: "c", AWSRegion: "eu-west-1"}},
		{name: "eks-cluster with all-contexts", params: Params{Cbom: true, AllContexts: true, EKSCluster: "c"}, wantErr: "--eks-cluster"},
		{name: "aws-region with all-contexts", params: Params{Cbom: true, AllContexts: true, AWSRegion: "r"}, wantErr: "--aws-region"},
		{name: "bad include regex", params: Params{Cbom: true, AllContexts: true, Include: []string{"ok", "(unclosed"}}, wantErr: `"(unclosed"`},
		{name: "bad exclude regex", params: Params{Cbom: true, AllContexts: true, Exclude: []string{"[a-"}}, wantErr: `"[a-"`},
		{name: "format table", params: Params{Cbom: true, Format: "table"}},
		{name: "format json", params: Params{Cbom: true, Format: "json"}},
		{name: "format unknown", params: Params{Cbom: true, Format: "xml"}, wantErr: "--format"},
		{name: "format wrong case", params: Params{Cbom: true, Format: "JSON"}, wantErr: "table, json"},
		{name: "positional argument", params: Params{Cbom: true, Args: []string{"x"}}, wantErr: "unexpected argument"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.params.Validate()
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestBuildAnalyzerManagerArgs(t *testing.T) {
	// No cluster flag: neither --all-contexts nor --context is forwarded (current context only).
	args := BuildAnalyzerManagerArgs(&Params{Cbom: true}, "/out")
	assert.Equal(t, []string{"cluster-cbom", "--output-dir=/out"}, args)

	args = BuildAnalyzerManagerArgs(&Params{Cbom: true, AllContexts: true, Include: []string{"prod"}, Exclude: []string{"prod-2"}, Jobs: "2", NoProbe: true}, "/out")
	assert.Equal(t, []string{"cluster-cbom", "--all-contexts", "--include=prod", "--exclude=prod-2", "--jobs=2", "--no-probe", "--output-dir=/out"}, args)

	// --include and --exclude are repeatable scanner flags: one flag per item.
	args = BuildAnalyzerManagerArgs(&Params{Cbom: true, AllContexts: true, Include: []string{"prod", "stage"}, Exclude: []string{"dev"}}, "/out")
	assert.Equal(t, []string{"cluster-cbom", "--all-contexts", "--include=prod", "--include=stage", "--exclude=dev", "--output-dir=/out"}, args)

	args = BuildAnalyzerManagerArgs(&Params{Cbom: true, MaxProbeTargets: "0", DetectTLSInterception: true, EKSCluster: "c1", AWSRegion: "eu-west-1"}, "/out")
	assert.Equal(t, []string{"cluster-cbom", "--max-probe-targets=0", "--detect-tls-interception", "--eks-cluster=c1", "--aws-region=eu-west-1", "--output-dir=/out"}, args)

	// --format is a CLI-side output option: it is never forwarded to the Analyzer Manager.
	args = BuildAnalyzerManagerArgs(&Params{Cbom: true, Format: FormatJSON}, "/out")
	assert.Equal(t, []string{"cluster-cbom", "--output-dir=/out"}, args)
}

func TestResolveOutputDir(t *testing.T) {
	// Default: a temp dir is created and kept.
	dir, err := ResolveOutputDir(&Params{})
	require.NoError(t, err)
	defer func() { assert.NoError(t, os.RemoveAll(dir)) }()
	info, err := os.Stat(dir)
	require.NoError(t, err)
	assert.True(t, info.IsDir())

	// User dir is used as is, and created when missing.
	userDir := filepath.Join(t.TempDir(), "results")
	dir2, err := ResolveOutputDir(&Params{OutputDir: userDir})
	require.NoError(t, err)
	assert.Equal(t, userDir, dir2)
	assert.DirExists(t, userDir)
}

func TestRunValidatesBeforeAnything(t *testing.T) {
	err := NewScanCommand(&Params{}).RunWithContext(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--cbom")
}

func TestSplitList(t *testing.T) {
	assert.Equal(t, []string{"a", "b"}, SplitList(" a;;b ; "))
	assert.Empty(t, SplitList(""))
}
