package cluster

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestOptionsArgs(t *testing.T) {
	// No cluster flag: neither --all-contexts nor --context is forwarded (current context only).
	assert.Equal(t, []string{"cluster-cbom", "--output-dir=/out"}, Options{}.Args("/out"))

	args := Options{AllContexts: true, Include: []string{"prod"}, Exclude: []string{"prod-2"}, Jobs: "2", NoProbe: true}.Args("/out")
	assert.Equal(t, []string{"cluster-cbom", "--all-contexts", "--include=prod", "--exclude=prod-2", "--jobs=2", "--no-probe", "--output-dir=/out"}, args)

	// --include and --exclude are repeatable scanner flags: one flag per item.
	args = Options{AllContexts: true, Include: []string{"prod", "stage"}, Exclude: []string{"dev"}}.Args("/out")
	assert.Equal(t, []string{"cluster-cbom", "--all-contexts", "--include=prod", "--include=stage", "--exclude=dev", "--output-dir=/out"}, args)

	args = Options{MaxProbeTargets: "0", DetectTLSInterception: true, EKSCluster: "c1", AWSRegion: "eu-west-1"}.Args("/out")
	assert.Equal(t, []string{"cluster-cbom", "--max-probe-targets=0", "--detect-tls-interception", "--eks-cluster=c1", "--aws-region=eu-west-1", "--output-dir=/out"}, args)
}

func TestOptionsValidate(t *testing.T) {
	assert.NoError(t, Options{}.Validate())
	assert.NoError(t, Options{MaxProbeTargets: "0"}.Validate())
	assert.NoError(t, Options{MaxProbeTargets: "100000"}.Validate())
	assert.ErrorContains(t, Options{MaxProbeTargets: "100001"}.Validate(), "--max-probe-targets")
	assert.ErrorContains(t, Options{AllContexts: true, EKSCluster: "c"}.Validate(), "--eks-cluster")
	assert.ErrorContains(t, Options{Include: []string{"prod"}}.Validate(), "--all-contexts")
	assert.ErrorContains(t, Options{AllContexts: true, Include: []string{"(unclosed"}}.Validate(), `"(unclosed"`)
}
