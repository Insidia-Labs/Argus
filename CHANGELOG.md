# Changelog

Each `## ` heading is one release of the `insidia` CLI. The release workflow publishes the section whose version matches the pushed `v*` tag as the GitHub release notes.

## Unreleased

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

- Trivy runs with `--disable-telemetry`. Before this, Trivy 0.75 sent usage data to `check.trivy.dev`. The egress proxy refused it, and every check that used Trivy failed.
- promptfoo 0.124 posts a "telemetry disabled" event to `r.promptfoo.app` even with telemetry off. The proxy still refuses it, but the refusal no longer fails the promptfoo check.
- `web.sqli` treats a database driver in an error stack as a SQL error, for apps that hide the error message. Recognised drivers include Sequelize, node-postgres, MySQL, psycopg, PyMySQL, SQLAlchemy, JDBC and SQL Server.
- `api.bola_idor` finds personal fields in nested objects. It also flags two kinds of reply:
  - records of different owners, when the same request with no credentials is refused
  - a record marked private (such as `public: false`) returned to a caller with no credentials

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
