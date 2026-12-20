# Versions, tags and GitHub releases

The toolkit version is recorded in `VERSION` as plain `x.y.z`. The README heading reads `# DNSSEC toolkit x.y.z`. Each released version has a Git tag `vX.Y.Z` at the release commit and a GitHub Release with the same tag.

A Git tag is a Git ref. The GitHub Releases sidebar reads GitHub Release objects. A tag without a Release object does not appear in that sidebar, so create both for every version and keep them aligned.

## Places checked per release

| Place | Value | Example |
|---|---|---|
| `VERSION` | plain version without a `v` prefix | `0.3.23` |
| README heading | `# DNSSEC toolkit x.y.z` | `# DNSSEC toolkit 0.3.23` |
| Versioned docs | status line and release table | `docs/MTL-DRAFT-07.md` |
| Git tag | `vX.Y.Z` at the release commit | `v0.3.23` |
| GitHub Release | same tag and a `vX.Y.Z: summary` title | `v0.3.23: ...` |

The latest GitHub Release tag, `VERSION` and the README heading name the same version.

## Release steps

1. Update `VERSION`, the README heading and versioned docs. Update test counts, claims, evidence links and `docs/MTL-DRAFT-07.md` when the change affects them.
2. Run the checks for the changed area, including the regression suites and any optional patched-stack check.
3. Regenerate `SHA256SUMS` over the tracked files plus new files, excluding `SHA256SUMS` itself:

```sh
git ls-files | grep -v '^SHA256SUMS$' | sort | sed 's#^#./#' | xargs sha256sum > SHA256SUMS
sha256sum -c SHA256SUMS
```

   Add new untracked files to the list before running the command.

4. Stage named paths only, review the staged diff, then commit with a message `Release X.Y.Z: summary`.
5. Create an annotated tag and push the branch and tag:

```sh
git tag -a vX.Y.Z -m "X.Y.Z"
git push origin main
git push origin vX.Y.Z
```

6. Create the GitHub Release from the existing tag. Use `--latest=true` for the newest version and `--latest=false` for historical backfills:

```sh
gh release create vX.Y.Z --verify-tag --latest=true \
  --title "vX.Y.Z: summary" --notes-file release-notes.md
```

7. Verify the refs and the release list:

```sh
git rev-parse HEAD origin/main "vX.Y.Z^{}"
gh release list --limit 5
gh release view vX.Y.Z --json name,tagName,isDraft,isPrerelease
```

## Release notes

Release notes state the code, docs, tests and evidence added or changed in that version. Use the release commit message and `docs/MTL-DRAFT-07.md` rows as source material. For a version with no live change, state that no live zone, server or NS-Global record changed.

## Historical releases

Tags `v0.1.0` through `v0.3.19` existed before this guide. GitHub Release objects were created for `v0.3.3` through `v0.3.19` on 2026-12-18 from their release commits and recorded plan rows. Existing tags were not moved or rewritten.

Existing annotated and lightweight tags remain valid. New tags use annotated tags.
