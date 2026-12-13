# Contributing

## Setup

Requires Python 3.14 and [uv](https://docs.astral.sh/uv/).

```bash
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
```

## Releasing

Releases combine two kinds of Git refs:

- **Release branches** (`release/X.Y`) are lines of maintenance. Patch
  fixes land on them.
- **Tags** (`vX.Y.Z`) mark the exact commit of each release, forever.
  GitHub Releases, `pip install git+…@vX.Y.Z`, and the changelog's
  version links point at tags.

Both are protected by repository rulesets. Only the release manager can
create or push release branches, and create release tags. Nobody can
move or delete a tag, and nobody can delete a release branch or
force-push to it. Commits on `main` and on release branches must be
signed, and `main` only changes through squash-merged pull requests.

`main` always carries the development version of the next minor release,
`X.Y.0.dev0`, never a released one. An install from `main` then reports a
version that sorts after every release it contains, and that no release
ever had. Only release branches carry released versions, so only they are
tagged.

### A new minor release (X.Y.0)

1. On `main`, set the version from `X.Y.0.dev0` to `X.Y.0` in
   `pyproject.toml` and `uv.lock` (`uv lock` updates the second). In
   `CHANGELOG.md`, move the `[Unreleased]` entries under a new
   `## [X.Y.0] - YYYY-MM-DD` heading, and add its link at the bottom:
   `[X.Y.0]: https://github.com/Quadratic-Labs/cairn-vault/releases/tag/vX.Y.0`.
   Point `[Unreleased]` at `compare/vX.Y.0...HEAD`. Merge this through a
   pull request.
2. Cut the release branch from `main`:

   ```bash
   git switch main && git pull --ff-only
   git switch -c release/X.Y
   git push -u origin release/X.Y
   ```

3. Tag the release with a signed tag, then push the tag. The push
   publishes the release (see [Publishing a release](#publishing-a-release)):

   ```bash
   git tag -s vX.Y.0 -m "CairnVault X.Y.0"
   git push origin vX.Y.0
   ```

4. Open the next development line: a pull request that sets the version on
   `main` to `X.(Y+1).0.dev0`, in the same two files. The changelog does
   not change.

### A patch release (X.Y.Z)

1. Land the fix on `main` first when it applies there, through a pull
   request as usual. A fix that only concerns the old line goes straight
   to the release branch; skip to step 2. Then bring the fix onto
   `release/X.Y` in one of two ways:

   - **Fast-forward**, when the release branch has no commits of its own
     since it was cut, and everything on `main` since then should ship:

     ```bash
     git fetch origin
     git log --oneline origin/release/X.Y..origin/main   # all of these will ship
     git switch release/X.Y && git merge --ff-only origin/main
     ```

     This brings `main`'s development version too. Do not push before
     step 2 sets the release version.

   - **Cherry-pick** otherwise: when `main` has changes that must not ship
     in a patch, or when the release branch already has commits of its
     own. The version bump of any earlier patch release is such a commit,
     so from the second patch release on a line, this is the only option:

     ```bash
     git switch release/X.Y && git pull --ff-only
     git cherry-pick -x <commit-on-main>
     ```

   `git merge --ff-only` refuses to run when a fast-forward is not
   possible, so it is safe to try first.
2. On `release/X.Y`, set the version to X.Y.Z in `pyproject.toml` and
   `uv.lock`, add the changelog entry and its link, commit, and push.
3. Tag `vX.Y.Z` on the release branch with a signed tag, and push it.
   That publishes the release, as above.
4. Bring the changelog entry back to `main`, so `main`'s changelog lists
   every release. Only the changelog: `main` keeps its development
   version.

### Publishing a release

Pushing a `vX.Y.Z` tag runs the `Publish` workflow
(`.github/workflows/publish.yml`):

1. **Build:** it fails unless the tag equals `v` plus the version in
   `pyproject.toml`, and unless the tagged commit is on `release/X.Y`. It
   then builds the sdist and wheel and checks them with
   `twine check --strict`.
2. **PyPI:** it uploads the distributions to
   [PyPI](https://pypi.org/project/cairnvault/) with Trusted Publishing,
   through the `pypi` deployment environment. No API token is stored
   anywhere: PyPI trusts this workflow in this repository.
3. **GitHub Release:** it creates the release for the tag, with the
   matching `CHANGELOG.md` section as notes and the distributions
   attached.

PyPI versions are immutable. A version can never be uploaded twice, even
after it is deleted, so check the version and the changelog before
pushing the tag. A mistake means a new patch version.

The trust between PyPI and this repository is configured on PyPI, in the
`cairnvault` project's publishing settings: owner `Quadratic-Labs`,
repository `cairn-vault`, workflow `publish.yml`, environment `pypi`.

Build the distributions locally with:

```bash
uv build --no-sources            # sdist and wheel, into dist/
uvx twine check --strict dist/*
```
