# Contributing

Branch from `develop`. Commit subjects are Conventional Commits (`feat:`, `fix:`, `docs:`, `chore:`, `refactor:`, `test:`, `style:`, `perf:`, `ci:`, `build:`). Merge `develop` into `main` with `--no-ff`.

## Changelog

Towncrier owns `CHANGELOG.md`. Do not edit it in a pull request. Add one fragment under `changelog.d/`, named `<pull>.<type>.md`, or `+<slug>.<type>.md` when there is no pull request yet. `<type>` is one of `feature`, `bugfix`, `doc`, `removal`, or `misc`.

## Verification

`Cargo.toml` sets `rust-version` to 1.88. From a clean tree:

```console
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
scripts/check-deny-log-stays-out.sh
cargo deny check
python3 scripts/check_workflow_pins.py
```

`scripts/check-deny-log-stays-out.sh` runs the tests and fails if they write a deny log under the state directory. `python3 scripts/check_workflow_pins.py` requires every `uses:` reference in `.github/workflows/` to be a 40-character commit SHA.

## Workflows

Every workflow under `.github/workflows/` pins each action to a full commit SHA and declares a top-level `permissions:` block.

## Security

Vulnerability reports follow [SECURITY.md](SECURITY.md). Do not open a public GitHub issue for them.
