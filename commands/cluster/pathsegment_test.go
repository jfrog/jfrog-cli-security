package cluster

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSafePathSegment(t *testing.T) {
	tests := map[string]string{
		"prod":              "prod",
		"arn:aws:eks:r/foo": "arn_aws_eks_r_foo",
		"../etc/passwd":     "etc_passwd",
		"..":                "cluster",
		".":                 "cluster",
		"":                  "cluster",
		"a b":               "a_b",
		"///":               "cluster",
		".hidden":           "hidden",
		"クラスタ":              "cluster",
	}
	for in, want := range tests {
		assert.Equal(t, want, SafePathSegment(in), in)
	}
	long := SafePathSegment(strings.Repeat("a", 500))
	assert.LessOrEqual(t, len(long), 100)
}
