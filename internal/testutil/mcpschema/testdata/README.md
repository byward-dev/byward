# MCP's own schemas

`schema.json` of each MCP revision a client can speak to byward, unchanged from
[modelcontextprotocol/modelcontextprotocol](https://github.com/modelcontextprotocol/modelcontextprotocol).
Tests only; nothing of it is in the binary.

| File | Source | Commit |
|---|---|---|
| `2025-11-25.json` | `schema/2025-11-25/schema.json` | `c4c367f9f58296a7053f5c78a52fd02bfbb56a49` |
| `2026-07-28.json` | `schema/2026-07-28/schema.json` | `de10e9ade14b9ba96c6dbc2f08f25818eadae5cc` |

**License:** the project is moving from the MIT License to Apache-2.0, so parts of these files are under
one and parts under the other. `LICENSE` is its license file, unchanged.

**A new revision:** add its `schema.json` here with its commit, name it in `mcpschema.go` (`revisionsHere`
too), and add its rows to the tables that call `mcpschema.Table`.
