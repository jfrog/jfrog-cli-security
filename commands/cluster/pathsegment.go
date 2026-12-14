package cluster

import (
	"regexp"
	"strings"

	"github.com/jfrog/jfrog-cli-security/utils"
)

// maxPathSegmentLength bounds the cluster name used as a path segment.
const maxPathSegmentLength = 100

var unsafePathChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// SafePathSegment turns a cluster name into one safe Artifactory path segment: only [A-Za-z0-9._-] are kept,
// every other run of characters (including separators) becomes "_", leading dots and underscores are trimmed
// so the result can never be "." or "..", and the length is bounded. An empty result becomes "cluster".
// Use it for the repo_path and file_name of an upload, never the raw or printed name.
func SafePathSegment(name string) string {
	segment := unsafePathChars.ReplaceAllString(utils.Sanitize(name), "_")
	segment = strings.Trim(segment, "._")
	if len(segment) > maxPathSegmentLength {
		segment = strings.TrimRight(segment[:maxPathSegmentLength], "._")
	}
	if segment == "" {
		return "cluster"
	}
	return segment
}
