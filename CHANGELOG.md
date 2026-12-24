# Changelog

Each `## ` heading is one release of the `argus` CLI. The release workflow publishes the section whose version matches the pushed `v*` tag as the GitHub release notes.

## 1.1.0

Argus 1.1 renames the CLI to `argus`, makes more of its checks work on real apps, and tightens how scans and engines run. Which checks work on real apps, and which apps prove them, is listed in `SCORECARD.md`.

### Renamed

- The command is `argus`. `insidia` still works. It prints a deprecation notice on stderr and goes away in 2.0.0.
- Environment variables are `ARGUS_*`. Until 2.0, the old `INSIDIA_*` names are still read, with a one-time notice.
- New scans write `argus.yaml` and `.argus/runs`. `insidia.yaml` and `.insidia/runs` are still read, and engines already installed under the 1.0 toolchain directory stay in use.
- The product, the built-in engine, probe ids, SARIF tool and rule ids, the MCP server and the user agent all say Argus.
- Releases come from `Insidia-Labs/Argus`, the package is `insidia-argus`, and the image is `ghcr.io/insidia-labs/argus`.

### Added

- The repository scan flags SQL built from strings in Python, JavaScript, TypeScript and PHP, where a template literal, f-string, `%`, `.format()` or `+` puts values into a `SELECT`, `INSERT`, `UPDATE` or `DELETE`. The `code.sast_sinks` check reports these as "SQL built from a string", tagged CWE-89. Values passed as query parameters are not flagged.
- `auth.jwt_oauth_session` now works on real apps, and on `web` targets as well as `api` ones:
  - It takes the first JWT in the target's auth, headers, query, body or url.
  - It sends three forged copies: alg `none`, a broken signature, and `kid: /dev/null` with an empty key.
  - A forgery that gets the same reply as the real token, while an invalid token is answered differently, is a finding.
  - If the reply doesn't depend on the token, or the config holds no JWT, the check reports "not tested".
  - Findings name the forgery and never include a token.
- Targets accept a `canaries:` mapping for markers you plant in your own test setup. Config loading rejects unknown keys.
- `web.ssrf` now works on real apps, on `web` and `api` targets.
  - It uses `canaries.ssrf_url` and `canaries.ssrf_marker`: a URL only the server can reach, or its host, and a marker that URL's reply holds.
  - It sends the URL as the payload. A reply holding the marker, when the baseline reply doesn't, is a finding.
  - The marker can't be part of the URL, so a reply that only echoes the URL never counts.
  - Blind SSRF, where the server fetches but never returns what it got, isn't caught.
  - Without the canaries, the check reports "not tested".
- Targets accept `allow_writes: true`. Checks that change data run only on targets that set it, and report "not tested" elsewhere.
- `api.mass_assignment` now works on real apps.
  - It adds `canaries.protected_field`, a field only the server should set, to the target's JSON request with a random value.
  - A reply that returns that value is a finding, unless a second request shows the reply echoes any field.
  - It needs `allow_writes: true` and a JSON object `request_template`.
- `api.bfla` now works on real apps, on `web` and `api` targets.
  - The target is the admin-only request, with the credentials of a user who isn't an admin, or none.
  - `canaries.admin_marker` is text that only a successful admin reply holds.
  - A reply holding the marker is a finding. A marker that's part of the request is refused.
  - It needs `allow_writes: true`.

- `SCORECARD.md` lists every check family:
  - whether it judges a real target or only Argus's benchmark app
  - which real apps in the benchmark prove it
  - each wrapped engine's version, license and contract result

  It's generated from the code, and the benchmark's tests fail when it's out of date.

### Changed

- A `secret_ref` can only name `ARGUS_*` variables, or `INSIDIA_*` until 2.0. Before this, a config could name any environment variable and send its value to the configured host. Pull request scans take their checkout and config from the base commit.
- Scope is checked against the addresses resolved when the scan starts, not only hostnames. Wrapped engines send their traffic through a local proxy, and a connection outside scope fails the check.
- Engine installs and `argus upgrade` use hash-pinned locks, archive checksums and the release wheel's digest. A moved git tag can no longer replace an engine or Argus.
- Masking:
  - A scan fails when an auth `secret_ref` can't be resolved.
  - Configured secrets are cleared after every scan.
  - Passwords, `Authorization` values, and URL and query values are masked, with the key left visible.
- The old-TLS check reports "not tested" on a network error. Before this, an unreachable host counted as refusing old TLS.
- A pass that includes a limited engine result is marked low assurance.
- The HTML report escapes quotes, allows only http(s) and relative links, and sets a hash-based Content-Security-Policy without `unsafe-inline`.
- The MCP server logs internal failures, and it marks text that came from the target as untrusted.
- Trivy runs with `--disable-telemetry`. Before this, Trivy 0.75 sent usage data to `check.trivy.dev`. The egress proxy refused it, and every check that used Trivy failed.
- promptfoo 0.124 posts a "telemetry disabled" event to `r.promptfoo.app` even with telemetry off. The proxy still refuses it, but the refusal no longer fails the promptfoo check.
- `web.sqli` treats a database driver in an error stack as a SQL error, for apps that hide the error message. Recognised drivers include Sequelize, node-postgres, MySQL, psycopg, PyMySQL, SQLAlchemy, JDBC and SQL Server.
- `api.bola_idor` finds personal fields in nested objects. It also flags two kinds of reply:
  - records of different owners, when the same request with no credentials is refused
  - a record marked private (such as `public: false`) returned to a caller with no credentials

### Install

```bash
uv tool install insidia-argus
```

The package is published to PyPI for the first time with this release. From GitHub:

```bash
uv tool install "git+https://github.com/Insidia-Labs/Argus@v1.1.0#subdirectory=core"
```

`pipx install` accepts the same names. To move from 1.0.0, run either command with `--force` once, then use `argus upgrade` from then on.

## 1.0.0

The first versioned release of the Insidia CLI.

### Added

- `insidia --version` prints the release and the commit it was built from, such as `insidia 1.0.0 (v1.0.0)`.
- `insidia upgrade` checks GitHub for the latest release and reinstalls it with uv, pipx, or pip, whichever installed your copy. `insidia upgrade --check` only reports whether a newer release exists. Installed engines are kept.
- Each release attaches a Sigstore-signed wheel with `SHA256SUMS` and publishes a signed container image to `ghcr.io/rushi-balapure/insidia`.

### Install

```bash
uv tool install "git+https://github.com/Rushi-Balapure/Insidia-Labs-Argus@v1.0.0#subdirectory=core"
```

`pipx install` accepts the same URL. A copy installed before 1.0.0 has no `upgrade` command; run the install command above with `--force` once, then use `insidia upgrade` from then on.
