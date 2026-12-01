# Source of this copy

`docs/spec` is a verbatim public copy of `docs/spec` in the Zeus application repository (`Vernesystems/zeus`, private). The normative text lives there; this copy lets the zeus-core conformance tests and the `Spec fixtures match zeus docs/spec` check run without access to the private repository, including on pull requests from forks.

| Field | Value |
|---|---|
| Source repository | `Vernesystems/zeus` |
| Source path | `docs/spec` |
| Source commit | `f6b32493105b3ae66a02241c685b8255647f829f` (zeus `main`, 31 October 2026; last spec change `c0cb1f9`) |
| Copied | 1 December 2026 |
| Omitted | nothing: every tracked file under `docs/spec` is copied byte for byte. This file is the only addition. |

Before publishing, the copy was reviewed for private material. It contains no credentials, internal hostnames or unreleased plans: hosts are reserved example domains (`zeus.invalid`, `example.org`, documentation IP ranges) or public vendor documentation, and mentions of Ogun refer to the published sibling product.

## Keeping it current

A spec change lands in `Vernesystems/zeus` first, then here:

```sh
# from this repository, with the zeus checkout beside it
rm -rf docs/spec.new && mkdir docs/spec.new
git -C ../zeus archive HEAD docs/spec | tar -x -C docs/spec.new
cp docs/spec/SOURCE.md docs/spec.new/docs/spec/ && rm -rf docs/spec && mv docs/spec.new/docs/spec docs/spec && rm -rf docs/spec.new
node scripts/sync-spec-fixtures.mjs .     # refresh spec-fixtures/ from the copy
```

Then update the source commit above. The zeus repository's CI fails when its `docs/spec` differs from this copy (ignoring this file), so the two cannot drift silently.
