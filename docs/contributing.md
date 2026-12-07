# Contributing

Every change starts from an issue. The commands:

```bash
uv sync
uv run pytest -q          # unit tests
uvx --with mkdocs-material==9.7.7 --with 'mkdocs<2' mkdocs serve
```

## The contributor licence agreement

SesaMCP is sold under a commercial licence as well as the AGPL, so the maintainer must be able to license every line. A pull request from outside is merged after its author comments on it:

> I have read the CLA and I agree to it.

The [agreement](https://github.com/Marceltov/sesamcp/blob/main/CLA.md) is the Apache Individual Contributor License Agreement, with the maintainer as the party. You keep the rights to your own contribution. A server of your own built on SesaMCP, in your own repository, needs no agreement.

## Releasing

Python and TypeScript carry one version, and the image (the Go service, `go/`) gets it from the tag. CI has to be green for all three: the release checks them. A push to `main` builds the image as `:main`; a `v*` tag on `main` builds it as the version and `latest`, and the GitHub release. It also publishes to PyPI and npm, once each is set up (once, by the maintainer). Both trust the workflow itself, so no token is stored:

1. **PyPI:** under *Your account → Publishing*, add a pending publisher: project `sesamcp`, owner `Marceltov`, repository `sesamcp`, workflow `publish.yml`, environment `pypi`. Then set the repository variable `PUBLISH_PYPI` to `true`.
2. **npm:** a package must exist before it can trust a workflow, so the first version is published by hand (`npm login`, then `npm publish --access public` in `typescript/`, from the release's tag, after `npm ci && npm run build`). Then, in the package's settings, add a trusted publisher with the same owner, repository and workflow and the environment `npm`, and set `PUBLISH_NPM` to `true`.
