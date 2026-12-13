# Setup

[Back to Quick Start](../README.md#quick-start)

## Connecting AI Clients

Point your MCP client at `http://localhost:7780/mcp` (Streamable HTTP transport, JSON-RPC 2.0) for a local install, or at your remote server's public URL for a remote one.

### Claude Desktop

For a local server, use [`mcp-remote`](https://github.com/geelen/mcp-remote) to bridge Claude Desktop’s local stdio configuration to HTTP. Install Node.js so `npx` is available.

Add the following to your Claude Desktop config file (macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`; Windows: `%APPDATA%\Claude\claude_desktop_config.json`):

```
{
  "mcpServers": {
    "oh-my-graph": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "http://localhost:7780/mcp"
      ]
    }
  }
}
```

Restart Claude Desktop and check that the `oh-my-graph` tools are available.

### Claude Code

Claude Code natively supports Streamable HTTP MCP — no bridge required.

**Via CLI** (global scope, so the server is available from every project):

```
claude mcp add oh-my-graph --transport http --scope user http://localhost:7780/mcp
```

For project scope, run the command with `--scope project` from the project directory.

**Tip:** Add the following to your `~/.claude/CLAUDE.md` so Claude automatically loads graph context at the start of every session:

```
## oh-my-graph Knowledge Graph

At the start of every session, connect to the `oh-my-graph` MCP server:

1. Call `list_topics` to discover topic names.
2. Pick a topic based on the working directory, project name, or the user's first message. If it exists, check `get_topic` and skip it if it returns `archived: true`.
3. For exact categorical discovery, call `list_tags(<topic>)`, then `search_by_tags(<topic>, tags: [...])`. With no specific retrieval intent, call `read_hub_nodes(<topic>)` for a compact map of the topic's most-connected nodes.
4. Call `neighbors(<topic>, node_id, depth: 2)` on selected anchors to pull in graph-local context, then use `read_node` only for the final nodes that need full details. Use `read_nodes_since_date` for time-scoped context or `read_nodes_since_cursor` when resuming from a known checkpoint.

During the session, call `write` frequently to persist findings, decisions, and artifacts. Link related nodes with edges to preserve reasoning chains.
```

### Codex

```sh
codex mcp add oh-my-graph --url http://localhost:7780/mcp
```

Run `codex mcp list` to confirm registration, then start a new Codex session.

## Run the server

The install script accepts `INSTALL_DIR` for a custom install directory and `VERSION=vX.Y.Z` to pin a release.

Run the binary to choose a port or data directory.

```
oh-my-graph                  # listens on :7780, data at ~/.oh-my-graph
oh-my-graph --port 8080      # custom port
oh-my-graph --data /var/omg  # custom data directory
```

The server loads each topic graph into memory on first access and flushes writes to disk asynchronously. Multiple agents may connect concurrently.

## Security and Authentication

The server listens on all network interfaces by default. Restrict access with a firewall for local use. If other machines can reach the server, enable authentication and use HTTPS. This includes access through a reverse proxy, tunnel, or port forward.

If you followed Quick Start, stop the running server first. For Homebrew, run `brew services stop h0n9/devops/oh-my-graph`. For the installer, press Ctrl-C in the server terminal.

Replace both example values and start the server with `--auth`. Leave this terminal running. If the installer directory is missing from your PATH, use `"$HOME/.local/bin/oh-my-graph" --auth` as the last command.

```sh
export OMG_ISSUER='https://your-public-base-url'
export OMG_OWNER_PASSPHRASE='replace-with-your-secret'
oh-my-graph --auth
```

This turns on a full OAuth 2.1 Authorization Code + PKCE flow with Dynamic Client Registration — MCP clients self-register and your browser prompts once for the passphrase; bearer tokens on `/mcp` and `/omg-mcp` authorize every call after that. The web UI, including topic management, uses a separate session cookie issued by the in-app `/login` page after you enter the same passphrase.

Unauthenticated requests are limited, per caller address and, as a backstop, across all callers. Each limit allows a burst, then one more per interval, and answers `429` when empty:

| | Per address | All callers |
| --- | --- | --- |
| Wrong passphrases (`/login` and `/authorize` together) | 5, then 1 every 5 minutes | 10, then 1 every 30 seconds |
| Registrations (`/register`) | 5, then 1 every 5 minutes | 30, then 1 every 10 seconds |

Connected clients are not affected. Someone guessing from many addresses can still use up the shared limit and make you wait. `/register` also takes at most a 16 KB body, 10 redirect URIs of 2048 bytes and a 256-byte client name. The server keeps at most 200 clients: past that, the ones unused the longest and holding no token are removed. Restarting the server resets the rate limits.

The caller address comes from `X-Forwarded-For`. Each proxy appends the address it was reached from, so `--trusted-proxy-hops` says how many entries at the right were added by your own proxies, and the entry before them is used. The default is `2`. IPv6 addresses are counted by `/64`, and the TCP peer address is used if the header has too few entries.

| How clients reach the server | `--trusted-proxy-hops` |
| --- | --- |
| Directly, with no proxy | `-1` (ignore the header) |
| One reverse proxy that appends to the header | `0` |
| More proxies | one less than the number of entries they add |

Set it to match your setup. Too high, or any value other than `-1` with no proxy, lets a caller choose its own address and leaves only the shared limits. Too low puts callers who share a proxy under one address. To check, send a wrong passphrase and read `client=` in the `login POST: incorrect passphrase` log line; it should be your own public IP:

```sh
curl -4 -H 'X-Forwarded-For: 203.0.113.99' -d passphrase=wrong https://your-public-base-url/login
```

To see which AI clients are connected and cut one off, open `/agents` in the web UI. See [Manage connected agents](using-the-graph.md#manage-connected-agents).

### Token lifetimes and dropped connections

Access tokens last 1 hour and keep working across server restarts. Refresh tokens last 90 days from the last refresh and are strictly single use: each refresh returns a new one and the old one is marked used. A used token is remembered until its own expiry, also across restarts, so presenting it again is always recognised. That is called reuse, and the server treats it as a possible token leak. It revokes the active refresh token(s) of the chain the token belongs to and every access token issued from that chain, saves the change to disk, and answers `400 invalid_grant`. The client then has to authorize again. A token presented by a different client than it was issued to, or one that has already expired, is only rejected (`client_mismatch`, `expired`) and revokes nothing. Other chains and other clients keep working.

This also applies to a client that lost the response to its refresh and retries with the old token, and to two parallel refreshes with one token: the first rotates, the second counts as reuse. Clients must therefore refresh one at a time and store the new refresh token before using it again.

One case remains open: if several requests hit an expired access token at the same moment, a client such as claude.ai can still send two refreshes with one token. The second is reuse, and the client has to authorize again. The same can happen once on the restart that upgrades from v0.22.0 or earlier, because those versions never saved access tokens.

Refresh and access tokens are stored hashed in `oauth-refresh-tokens.enc` in the data directory, encrypted with a key derived from `OMG_OWNER_PASSPHRASE`. Used refresh tokens stay in it until they expire, one entry per refresh. Expired access tokens are left out when the file is saved or loaded. Removing the file or changing the passphrase, then restarting, invalidates both. Saving the file is best-effort: if a write fails, it is logged and the change (a rotation or a revocation) holds only until the next restart. After such a restart, the access tokens of a revoked chain can work again until they expire.

If a client still reports that its connection was invalidated, look at the server log. Each refresh logs a `refresh:` line:

```text
refresh: client_id="…" outcome=ok token=a1b2c3d4 duration=9ms family=0f1e2d3c successor=e5f6a7b8 token_age_ms=3600512 since_rotated_ms=- at=99aabbcc status=200 remote="10.0.0.1:5000" xff="203.0.113.7" ua="claude-code/2.0"
```

The first four fields are the original ones (`token` is a short digest of the presented token, or `none` if the request had no refresh token). The rest are appended after them:

- `family` names the chain of refresh tokens a client has been through, so you can tell connections apart. It is `-` when the token is unknown. A client that authorizes again starts a new chain. Tokens issued before the server recorded when a client was first authorized all fall back to the client's registration time, so older chains of one `client_id` share one `family`; tell those apart by following `successor` to `token`. Reuse revokes by `family`, so such older chains of one client are revoked together.
- `successor` is the digest of the new refresh token the response carried. The next request's `token` equals it, so matching the two follows a chain one hop at a time. Count the hops from the `token authorization_code: success` line, whose `refresh=` is the start of the chain.
- `token_age_ms` is how long ago the presented token was issued. `since_rotated_ms` is how long ago it was replaced, or `-` if it never was. `token_age_ms` is also `-` for a token loaded from a file written before the server recorded issue times.
- `at` is the digest of the access token returned. `status` is the HTTP status of the reply.
- `remote`, `xff` and `ua` are the caller's TCP address, `X-Forwarded-For` header and `User-Agent`, each cut at 200 bytes of the original value, counted before quoting, so an escaped value can take more space in the log. Behind a proxy `remote` is the proxy, so use `xff` to tell callers apart. `client_mismatch` lines also carry `token_client`, the client the token really belongs to, and `reuse_detected` lines carry `revoked_refresh` and `revoked_access`.

Every other auth line that involves a caller (`register:`, `token authorization_code: success`, `bearer:`) ends with the same `remote`, `xff` and `ua`. Raw tokens never appear in the log, only the 8-character digests above.

The log also shows how access tokens are used on `/mcp`, once per token:

- `bearer: first_use` is the first request with an access token, with its `family`, the `refresh` token issued with it (a digest) and `at_age_ms`, how old the access token was.
- `bearer: used_after_rotation` is the first request with an access token after the refresh token issued with it was replaced or forgotten (`since_rotated_ms` says how long ago, or `-` if the server no longer has that token). It does not by itself mean a second party holds an old copy: a single client can also trigger it, for example when a request that was already in flight uses the old access token while the client refreshes, or when it lost the response to its last refresh and keeps using the old access token until it expires. Neither this line nor `first_use` tells those cases apart from a second holder. Compare the `ua` and `xff` of the lines for one `family`, and look at whether the replaced token is presented again after its successor was used.
- `bearer: rejected` also carries `at`, `family` and `expired_ago_ms` when the token is known but expired.

The server does not save which of these lines it has printed, so a restart can print them once more for the same token.

What each `outcome` means:

- `ok` is healthy. A large `duration` points at a slow disk or lock contention, for example right after the host wakes.
- `reuse_detected` means a refresh token that was already used was presented again. The chain was revoked: `revoked_refresh` says how many active refresh tokens went (normally 1, the latest one; 0 if the chain was already revoked) and `revoked_access` how many live access tokens. Access tokens survive a restart, so ones issued before it are revoked and counted too. `since_rotated_ms` says how long ago the token was used. A few seconds usually means the client lost the response or refreshed twice in parallel; a long time suggests that another party holds a copy. Compare `ua` and `xff` with the earlier lines of the same `family`. The client has to authorize again.
- `unknown_token` means the client presented a token the server does not have. This happens after the token file was removed or the passphrase changed, after a chain was revoked and the client presents its newest token (for example on its next attempt after a `reuse_detected`), after the token expired and was purged, or when its agent was revoked while the request was in flight.
- `expired` means the server still has the token but it has passed its 90 days. Nothing is revoked.
- `internal_error` means the server could not generate random bytes. `client_gone` should not happen; report it if you see it. Both fail the request and change nothing.
- `client_mismatch` means the token was issued to a different client.
- `client_auth_failed` means the client is unknown, was revoked or pruned, sent a wrong secret or none, or sent no client ID.

At startup the server logs how many refresh and access tokens it loaded. It warns if it finds registered clients but no refresh tokens, or cannot decrypt the token file. Every connected client must then authorize again.

Rolling back to v0.22.0 cannot revive a revoked token: it ignores the stored access tokens and drops them on its next save. Because it rejects them, a client that refreshes in parallel, such as claude.ai, may have to authorize again after that restart. Rolling back to v0.20 or v0.21 is safe too: they read used tokens as superseded and honour them only for their retry window. Rolling back to a build older than v0.20.0 is also safe, but each client's previously used refresh token can become valid again until it is used or expires.

Use a reverse proxy to terminate HTTPS and limit inbound access with firewall rules where possible. See [Deploy on Sprites](#deploy-on-sprites) for a worked example.

## Deploy on Sprites

Set up [authentication](#security-and-authentication) before exposing your server. Keep the default private Sprite gateway while you set up the service. Choose gateway authentication for clients that can send a Sprite token, or oh-my-graph OAuth for clients that use OAuth.

1. Create the Sprite and install oh-my-graph.

   ```
   curl -fsSL https://sprites.dev/install.sh | sh
   sprite org auth
   sprite create oh-my-graph
   sprite use oh-my-graph
   ```

   ```
   sprite exec -- bash -c "export INSTALL_DIR=/home/sprite; curl -fsSL https://raw.githubusercontent.com/h0n9/oh-my-graph/main/install.sh | sh"
   ```

2. If you have existing data, stop writes to the source graph before archiving it. Upload and extract the archive before you start the service.

   ```
   tar -czf data.tar.gz -C ~/.oh-my-graph .
   sprite exec --file "data.tar.gz:/home/sprite/data.tar.gz" -- bash -c "mkdir -p /home/sprite/.oh-my-graph && tar -xzf /home/sprite/data.tar.gz -C /home/sprite/.oh-my-graph && rm /home/sprite/data.tar.gz"
   ```

3. Start the service using one of the authentication options below.

### Sprite gateway authentication

Keep the Sprite URL in its default `sprite` auth mode. Clients need a valid Sprites organization bearer token.

```
sprite exec -- sprite-env services create oh-my-graph --cmd /home/sprite/oh-my-graph --args "--port,7780,--data,/home/sprite/.oh-my-graph" --http-port 7780
```

```
curl -H "Authorization: Bearer $SPRITE_TOKEN" https://<sprite>-<org>.sprites.app/omg-mcp
```

### oh-my-graph OAuth

Replace the placeholders in the service command. Start the authenticated service before making the Sprite gateway public.

```
sprite exec -- sprite-env services create oh-my-graph --cmd /home/sprite/oh-my-graph --args "--port,7780,--data,/home/sprite/.oh-my-graph,--auth" --env "OMG_ISSUER=https://<sprite>-<org>.sprites.app,OMG_OWNER_PASSPHRASE=<your-passphrase>" --http-port 7780
sprite url update --auth public -s oh-my-graph
```

Set the connector URL in your client to `https://<sprite>-<org>.sprites.app/omg-mcp`. The client registers itself and your browser prompts for the owner passphrase. Use `/omg-mcp` on Sprites because the gateway reserves `/mcp` for its own server.

## Syncing across devices

Symlinking the data directory into iCloud Drive lets you share your graph across multiple Macs and browse it on iPhone.

**Fresh install (no existing data):**

```
mkdir -p "$HOME/Library/Mobile Documents/com~apple~CloudDocs/oh-my-graph"
ln -s "$HOME/Library/Mobile Documents/com~apple~CloudDocs/oh-my-graph" ~/.oh-my-graph
brew services start h0n9/devops/oh-my-graph
```

**Existing data at `~/.oh-my-graph`** — back up first (`cp -r ~/.oh-my-graph ~/.oh-my-graph.bak`), then:

```
brew services stop h0n9/devops/oh-my-graph
mv ~/.oh-my-graph "$HOME/Library/Mobile Documents/com~apple~CloudDocs/oh-my-graph"
ln -s "$HOME/Library/Mobile Documents/com~apple~CloudDocs/oh-my-graph" ~/.oh-my-graph
brew services start h0n9/devops/oh-my-graph
```

On each additional Mac, preserve any existing local graph in a backup before linking to the shared directory. The example assumes `~/.oh-my-graph.local-backup` is available.

```
brew services stop h0n9/devops/oh-my-graph
if [ -d ~/.oh-my-graph ] && [ ! -L ~/.oh-my-graph ]; then
  mv -n ~/.oh-my-graph ~/.oh-my-graph.local-backup
fi
ln -s "$HOME/Library/Mobile Documents/com~apple~CloudDocs/oh-my-graph" ~/.oh-my-graph
brew services start h0n9/devops/oh-my-graph
```

> Make sure only one machine runs the server at a time to avoid concurrent writes to the same file.
