# Security policy

## Reporting a vulnerability

Report it privately through [**Report a vulnerability**](https://github.com/Marceltov/sesamcp/security/advisories/new) on this repository's Security tab. Please do not open a public issue for it.

This covers the image `ghcr.io/marceltov/sesamcp` (the service in Go), the Python and TypeScript libraries and their `sesamcp` commands, and the packages `sesamcp` on npm and PyPI.

Helpful in a report: the version or image tag, the configuration as far as it matters (without secrets), and the steps that show the problem.

You get an answer within seven days. Once a fix is released, the advisory is published and names you, unless you would rather not be named.

## Supported versions

Security fixes go into a new release, and only the newest release gets them. There are no backports to older versions.

| Version | Security fixes |
|---|---|
| newest release | yes |
| anything older | no: upgrade to the newest release |

## What each release carries

Each [release](https://github.com/Marceltov/sesamcp/releases) after 0.3.2 has two SBOM files (CycloneDX): `sesamcp-X.Y.Z-npm.cdx.json` lists the TypeScript package's dependencies, `sesamcp-X.Y.Z-image.cdx.json` what is in the image (linux/amd64): since 0.6.0 the Go modules in its binary and the CA certificates, before that the Python dependencies. The image also carries an SBOM and a build provenance attestation:

```sh
docker buildx imagetools inspect ghcr.io/marceltov/sesamcp:X.Y.Z --format '{{ json .SBOM }}'
docker buildx imagetools inspect ghcr.io/marceltov/sesamcp:X.Y.Z --format '{{ json .Provenance }}'
```

## How this repository watches

- **Dependabot** alerts, and weekly pull requests for new versions, merged by hand.
- **CodeQL** on every pull request and weekly, from a workflow shared by the maintainer's repositories. It leaves out the tests and nothing else.
- **Secret scanning** with push protection.
- **A daily audit** of the production dependencies and the published image (`.github/workflows/audit.yml`).
