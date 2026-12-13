# Development

This document tells you how to work on the Firestarter UI. To use it, refer to the
[README](README.md).

## Set up and run the checks

```bash
pip install -e '.[test]'
ruff check .
ruff format --check .
mypy firestarter_ui
QT_QPA_PLATFORM=offscreen pytest
```

Headless Qt tests need `QT_QPA_PLATFORM=offscreen`. CI runs the same checks, runs the tests on
the Python versions in its matrix, builds the sdist and the wheel, and checks them with
`twine check --strict`.

## Releasing

The tag is the version: `setuptools-scm` reads it, and no file holds it. Push a tag only when you
want to publish. A PyPI version can never be reused.

```bash
git tag <X.Y.ZbN> <commit-on-main>
git push origin <X.Y.ZbN>
```

The tag must be `X.Y.Z`, `X.Y.ZbN` or `X.Y.ZrcN` and must point at a commit on `main`. Its `X.Y`
must be the line of the `firestarter>=X.Y.Z` pin in `pyproject.toml`. A `bN` or `rcN` tag makes a
pre-release. `release.yml` then runs these jobs:

1. `check` validates the tag.
2. `ci` runs the full CI workflow as the gate.
3. `build` builds the sdist and the wheel once, checks that the file names carry the tag's version,
   and runs `twine check --strict`.
4. `github` creates the GitHub release with the built files.
5. `pypi` uploads the same files to PyPI with trusted publishing (OIDC), so no PyPI secret exists.

If the `pypi` job fails, re-run it. If that is not possible, run `publish.yml` manually and select
the release tag in "Use workflow from".

One-time setup (repository owner):

- PyPI project `firestarter-ui` → Publishing → add a trusted publisher: owner `henols`,
  repository `firestarter_ui`, workflow `release.yml`, environment `pypi`. Add a second one
  for workflow `publish.yml`.
- GitHub → Settings → Environments → create `pypi`, and allow deployments only from tags that
  match `*.*.*`.
- GitHub → Settings → Rules → add a tag ruleset for `*.*.*` so that only the owner can create
  those tags.
