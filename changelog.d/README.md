# Changelog files

A pull request that an operator, a user or an upstream's author can notice adds a file here. It doesn't edit
[CHANGELOG.md](../CHANGELOG.md): the release joins these files into it ([release guide](../docs/maintainers/release.md)).
So two pull requests never conflict over the changelog.

## The name

`<number>.<section>.md`, for example `1276.changed.md`.

- **The number** is the issue's, or the pull request's when there is no issue. An entry in the file links it:
  `/issues/N` for an issue, `/pull/N` for a pull request.
- **The section** is one of:

  | Section | For |
  |---|---|
  | `breaking` | a change that can stop a working deployment from starting, or refuse something it accepted before; the pull request's title has `!` |
  | `added` | something new |
  | `changed` | something that works differently, and breaks nothing |
  | `fixed` | a bug |
  | `security` | a security fix, or a stronger defence |

- **A second file** for the same number and section gets a suffix: `1176-refresh.fixed.md`. Each pull request
  adds its own file, and never an entry to another's.
- A change that belongs in two sections gets two files.

## The text

```markdown
- **What changed, in one sentence on one line** ([#1276](https://github.com/byward-dev/byward/issues/1276)).
  What it means for the reader, each line indented by two spaces. See
  [upgrading](/docs/how-to/upgrade.md#every-upgrade).
```

- **You may leave out the pull request's link.** The release takes it from the merge commit. Two links have
  `, ` between them, the pull request first. If you rename another pull request's file, add that one's link.
- **A link into the repository starts with a slash,** as above. The release takes the slash off.
- **A breaking entry links its steps** in the [upgrade guide](../docs/how-to/upgrade.md), which the same pull request adds.
- One file may hold several entries.

`mise run lint:docs`, part of `mise run check`, checks the names and the form.
