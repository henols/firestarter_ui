# Firestarter UI

Desktop UI for the [Firestarter](https://github.com/henols/firestarter) EPROM programmer.

- Searchable list of all supported chips, with type and pin-count filters (`Ctrl+K`)
- Hex viewer with go-to, find, and compare-with-file
- Chip info dialog (Tools → Chip info…, Ctrl+I) with drawn package pinout and RURP jumper settings
- Log window with level filter
- Read, write, verify, blank check, chip ID, erase and hardware info

Every hardware action runs the `firestarter` CLI, so the UI keeps the CLI's safety checks.

Install it from source. The `firestarter-ui` package on PyPI is still the old Tk UI (0.1.x), and
a release of this UI is not published yet.

```bash
pip install git+https://github.com/henols/firestarter_ui.git
firestarter-ui
```

The install pulls in the `firestarter` CLI (3.3.x) from PyPI.

For development: `pip install -e .[test]`, then `ruff check .`, `ruff format --check .`,
`mypy firestarter_ui` and `pytest`. Headless Qt tests need `QT_QPA_PLATFORM=offscreen`.
CI runs the same checks, runs the tests on Python 3.11, 3.12 and 3.13, builds the sdist and the
wheel, and checks them with `twine check --strict`.

## Releasing

The tag is the version: `setuptools-scm` reads it, and no file holds it. Push a tag only when you
want to publish. A PyPI version can never be reused.

```bash
git tag 3.3.0b1 <commit-on-main>
git push origin 3.3.0b1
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

Report problems in the project tracker,
[henols/firestarter](https://github.com/henols/firestarter/issues). Documentation is on the
[wiki](https://github.com/henols/firestarter/wiki).
