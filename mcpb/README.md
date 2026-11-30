# keyreeve in the MCP Registry

keyreeve is listed in the [official MCP Registry](https://registry.modelcontextprotocol.io) as
`io.github.carlostapiacl/keyreeve`, as an MCP Bundle (`.mcpb`) attached to each release.

The bundle ships no binary. `server/keyreeve-mcp` starts the `keyreeve-vault mcp` that comes inside Keyreeve.app, so
the server is always the one next to your vault, signed by the same build. Without the app it says how to install it
and exits.

To build it for a release:

```bash
cd mcpb && zip -X -r ../keyreeve-mcp.mcpb manifest.json server
shasum -a 256 ../keyreeve-mcp.mcpb   # goes in server.json as fileSha256
```

Then set `version`, the release URL and `fileSha256` in `server.json` and run `mcp-publisher publish` from this folder.
