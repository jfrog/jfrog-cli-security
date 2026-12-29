package scan

import "github.com/jfrog/jfrog-cli-core/v2/plugins/components"

func GetDescription() string {
	return "Scan Kubernetes clusters for cryptographic assets and upload a CycloneDX CBOM per cluster to Xray."
}

func GetArguments() []components.Argument {
	return []components.Argument{}
}

func GetAIDescription() string {
	return `Scan the current (or all) Kubernetes contexts of the kubeconfig for cryptographic assets, write a CycloneDX CBOM per cluster, upload each CBOM to Xray and print a summary table on stdout (progress goes to stderr). With --format simple-json, stdout holds exactly one JSON document instead.

When to use:
- Build a quantum-readiness inventory of Kubernetes clusters.

Prerequisites:
- Configured JFrog Platform server (jf c add) with Xray, and an existing local generic repository named jf-cluster-scan that is indexed by Xray (the command fails if it does not exist; it does not create it).
- A kubeconfig with read-only access to the clusters.
- Entitlement to cluster CBOM scanning.

Common patterns:
  $ jf cluster scan --cbom
  $ jf cluster scan --cbom --context=prod-1
  $ jf cluster scan --cbom --format simple-json
  $ jf cluster scan --cbom --all-contexts --include="prod" --exclude="prod-2" --ignore-unreachable

Gotchas:
- --cbom is required. Unknown flags are rejected before any network call.
- --format accepts table (default) or simple-json; any other value is rejected before any network call. Parse the output only with --format simple-json.
- --include and --exclude work only with --all-contexts.
- The output directory (--output-dir, or a temporary directory) is kept and holds cluster host names.
- The command is hidden and not released yet.

Related: jf audit, jf upload-cdx`
}
