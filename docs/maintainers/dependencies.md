# Update a Go dependency

The [security posture](../security-posture.md#dependencies-and-supply-chain) lists each module `go.mod`
requires directly, with its version and what byward uses it for. `mise run check` (`lint:docs`) runs
`scripts/dependency-table-check.sh`, which fails when that table and `go.mod` disagree:

- a row's version is not the one `go.mod` requires;
- `go.mod` requires a module directly that has no row;
- a row names a module `go.mod` does not require directly (removed, or now `// indirect`);
- a module is in two rows.

So a pull request that changes a direct requirement, Dependabot's included, fails the
`scripts-docs-workflows` job until the table is updated in the same pull request.

## Update the table

1. Run `sh scripts/dependency-table-check.sh`. Each line names the row (`docs/security-posture.md:LINE`)
   or the requirement to fix.
2. In `docs/security-posture.md`, under "Dependencies and supply chain":
   - **A version moved:** set the row's version to the one in `go.mod`, as written there, pseudo-versions
     included.
   - **A new direct module:** add a row: the full module path in backticks, its version, and what
     byward uses it for, with the package (`internal/…`), or "Tests only:" when only tests import it.
     A new direct module is also a supply-chain decision: say why in the pull request.
   - **A module removed or now indirect:** remove its row, or its name from a shared row.
3. Modules released together at one version can share a row: list each full path in backticks,
   separated by commas, with the one version they share. When their versions part, split the row.
4. Run the script again; it prints nothing and exits 0 when the table matches.

For a Dependabot pull request, push the table change to its branch.
