<div align="center">

# jfrog-cli-security
[![Scanned by Frogbot](https://raw.github.com/jfrog/frogbot/master/images/frogbot-badge.svg)](https://github.com/jfrog/frogbot#readme)

</div>

| Branch |                                                                                                                                                                                            Status                                                                                                                                                                                            |
|:------:|:--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------:|
| main | [![Test](https://github.com/jfrog/jfrog-cli-security/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/jfrog/jfrog-cli-security/actions/workflows/test.yml?query=branch%main) [![Static Analysis](https://github.com/jfrog/jfrog-cli-security/actions/workflows/analysis.yml/badge.svg?branch=main)](https://github.com/jfrog/jfrog-cli-security/actions/workflows/analysis.yml) |
|  dev   |     [![Test](https://github.com/jfrog/jfrog-cli-security/actions/workflows/test.yml/badge.svg?branch=dev)](https://github.com/jfrog/jfrog-cli-security/actions/workflows/test.yml?query=branch%3Adev) [![Static Analysis](https://github.com/jfrog/jfrog-cli-security/actions/workflows/analysis.yml/badge.svg?branch=dev)](https://github.com/jfrog/jfrog-cli-security/actions/workflows/analysis.yml)      |

##  General

**jfrog-cli-security** is a Go module that encompasses the security commands of [JFrog CLI](https://docs.jfrog.com/integrations/docs/jfrog-cli). This module is an Embedded JFrog CLI Plugin and is referenced as a Go module within the [JFrog CLI codebase](https://github.com/jfrog/jfrog-cli).

## Environment Variables

| Variable | Default | Description |
| -------- | ------- | ----------- |
| `JFROG_CLI_SKIP_DEPENDENCIES_CHECKSUM_VERIFICATION` | `false` | When `true`, skips the remote checksum verification of the Analyzer Manager and the Xray-Lib plugin if they are already cached in `JFROG_CLI_DEPENDENCIES_DIR` for the requested version, so no request is sent to Artifactory or releases.jfrog.io. Intended for air-gapped environments, where the cache is pre-populated by running the scan once with internet access and copying the dependencies directory. A cache that was created without this version of the CLI has no version marker and is still verified remotely. |

## 🫱🏻‍🫲🏼 Contributions

We welcome contributions from the community through pull requests. To assist in enhancing this project, please review our [Contribution](CONTRIBUTING.md) guide.
