# Hash-locked workflow dependencies

GitHub Actions workflows install Python packages exclusively from these lock
files with `pip install --require-hashes --only-binary :all:` to satisfy the
OpenSSF Scorecard `Pinned-Dependencies` check and allow `dependency-audit`
(`pip-audit`) to auto-discover and scan every runtime dependency (`requirements.txt`).
The project itself is then installed with
`pip install --no-deps --no-build-isolation -e .`.

| Lock | Used by | Interpreter | Covers |
| --- | --- | --- | --- |
| `minimal/requirements.txt` | `ci.yml` (`minimal-deps-gate`) | universal, 3.12+ | runtime (`PyYAML`) + build backend |
| `ci/requirements.txt` | `ci.yml`, `sonarcloud.yml` | universal, 3.12+ | runtime + `test` + `beancount` + build backend |
| `build/requirements.txt` | future `publish.yml` | 3.12 | `build` extra (`build`, `twine`) + build backend |
| `copilot/requirements.txt` | `copilot-setup-steps.yml` | 3.12 | runtime + `dev` + build backend |

## Regenerating

Compile only against the default PyPI index (`https://pypi.org/simple`):

```bash
uv pip compile pyproject.toml requirements/build-backend.in \
  --universal --python-version 3.12 --generate-hashes --no-annotate \
  -o requirements/minimal/requirements.txt

uv pip compile pyproject.toml requirements/build-backend.in \
  --extra test --extra beancount \
  --universal --python-version 3.12 --generate-hashes --no-annotate \
  -o requirements/ci/requirements.txt

uv pip compile pyproject.toml requirements/build-backend.in \
  --extra build --python-version 3.12 --generate-hashes --no-annotate \
  -o requirements/build/requirements.txt

uv pip compile pyproject.toml requirements/build-backend.in \
  --extra dev --python-version 3.12 --generate-hashes --no-annotate \
  -o requirements/copilot/requirements.txt
```
