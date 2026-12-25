# Security design

## Access

- Every route needs a session unless it is listed in `PUBLIC_ENDPOINTS` (`auth/decorators.py`). A new route is therefore private by default.
- Sessions are checked against the database on each request. Signing out, disabling an account, changing a role or resetting a password takes effect immediately. Only a hash of the session token is stored.
- Changes need a CSRF token tied to the session. The optional GitHub webhook is authenticated by its HMAC signature instead.
- Accounts lock for 15 minutes after 5 failed logins, and each address is limited to 20 failures in 5 minutes. All failures return the same message.
- Users see only the repositories granted to them (`modules/access.py`). This covers scans, reports, figures, branches and false positives. Nobody can grant a repository they cannot see.
- Objects outside a user's scope are reported as not found.

## Scanned code is untrusted

- Tools run without a shell, with a minimal environment that holds none of the app's secrets.
- Scanners run isolated (`modules/sandbox.py`): read-only checkout, no access to `.env`, the database, home folders or other scans, and no network for OpenGrep, TruffleHog and the configuration check of Trivy.
- Nothing from the repository is executed: git hooks, filters, submodules and symlinks are off, and no packages are installed. `SNYK_ALLOW_BUILD=true` lifts this for Snyk.
- Scanner settings and ignore markers inside a repository are disregarded, so a pull request cannot hide its own findings.
- Pull requests are scanned at the exact commit GitHub announced, including those from forks.
- A scanner that is missing or fails makes the result incomplete, never clean.

## Data

- GitHub credentials are encrypted in the database. The key is in `.env`, which is readable only by its owner.
- Secrets are write-only in the settings API. Found secrets are never stored or logged, only their location.
- TruffleHog does not test found secrets against the services they belong to unless `TRUFFLEHOG_VERIFY=true`.
- With the office network turned on, Caddy serves HTTPS to the network and passes requests on through a socket only this user can open. The app's own port stays on 127.0.0.1 and does not trust forwarded addresses. Certificates are created locally or supplied by you.
- The app opens no tunnel and needs no public address. Pull requests are found with outgoing requests to GitHub.
- The private AI is off by default. Only loopback and private addresses are accepted, checked on every request after the name is resolved, without proxies or redirects. It gets the scanner report and up to 1,500 characters of the code around a finding, but no code for found secrets. Repository text in the question is marked as data. The answer is shown as plain text and nothing acts on it.
- Attack data (CISA KEV, EPSS) is downloaded as complete lists, so the servers do not learn which vulnerabilities are present. Incomplete or unknown answers are refused and the old lists stay.
- A strict Content Security Policy forbids inline and third-party scripts. The frontend never builds HTML from strings.

## Known limits

- With partial isolation (Landlock), a compromised scanner could still reach local services such as a Docker socket the app's user may use. Install bubblewrap, or give the app its own user. Without either, scanners can read the app's files. `SCANNER_SANDBOX=required` refuses to scan then.
- Trivy and Snyk need the network and share a cache folder between scans. git runs outside the isolation, with hooks, filters and submodules off.
- Backups contain all credentials together with their key.
- OpenGrep skips some folders by default, such as tests and vendored packages.
- A pull request passes if it adds nothing new. Someone who can push branches could open it against a branch that already contains a problem and then switch the target. It is scanned again, but keeps the old status until the next check (2 minutes by default).
- Access is managed here and does not follow permissions on GitHub: remove people in both places.
- There is no multi-factor authentication or single sign-on. Put an authenticating proxy in front if you need it.
- Hostile code can try to influence what the private AI says about it. Never accept a risk or a false positive because of an AI answer.
- An AI server on another computer is reached without encryption if its address starts with `http://`.
- The check for unused packages reads imports only. Code that loads packages in another way is not seen, so "No use found" is a hint.
- The configuration check reads files only, not running systems. Terraform modules from other servers are not followed.
- Not being marked as used in attacks does not mean that a vulnerability is harmless.
- Accounts can be locked on purpose by someone who knows a username.

## Upgrading from an earlier version

- Results from earlier versions can include `opengrep.json`, `truffle.json` and similar files in `logs/tool-output/`, and these can contain live secrets. The app no longer reads or serves them. Delete them, keeping `merged.json`.
- The ngrok token, webhook secret and GitHub private key could be read by every signed-in user. Rotate them.
