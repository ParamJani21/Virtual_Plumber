# Virtual Plumber

Self-hosted security dashboard for GitHub repositories. It scans branches and pull requests for insecure code, vulnerable dependencies and leaked secrets, reports the result back to GitHub, and routes false positives through a review.

| Scan | Tool | Finds |
|------|------|-------|
| `sats` | OpenGrep | Insecure code patterns |
| `sbom` | Trivy | Dependencies with known vulnerabilities |
| `secret` | TruffleHog | Passwords, keys and tokens |
| `snyk` | Snyk (optional, needs a token) | Code and dependency issues |

## Install

Any Linux distribution, or WSL on Windows, on x86-64 or ARM64:

```bash
./start.sh                     # http://localhost:5000
```

This installs everything on the first run, without questions, and then starts the dashboard. Expect about 700 MB of downloads. The scanners are pinned, checked by SHA-256 and kept in this folder. `sudo` is only used if git, curl or Python 3.10+ is missing. `./setup.sh` installs without starting.

Snyk also needs an API token, which you can enter in Settings.

Sign in as `admin`. The one-time password is in `initial-admin-password.txt`; the file is deleted once you choose your own. If you lose access, run `python3 scripts/init_db.py`.

## Your company name

Set one line in `.env`:

```env
COMPANY_NAME=Acme Corporation
```

It appears on every page, in exported reports, commit statuses and pull request comments. Reload the page to see it, no restart needed. All other settings are described in `.env.example`.

## Connect GitHub

1. Create a GitHub App with these repository permissions: **Contents** read, **Commit statuses** read and write, **Pull requests** read and write. Subscribe to **Pull request** events.
2. Set the webhook URL to `https://<your address>/github/webhook` with a random secret of at least 16 characters.
3. Install the App on your repositories.
4. In the dashboard, open **Settings** and enter the App ID, private key and webhook secret.

To receive webhooks without a public server, set `NGROK_OAUTH_TOKEN` and the app opens a tunnel when it starts.

### Pull request results

| Commit status | Meaning |
|---------------|---------|
| `success` | Every scanner ran, nothing critical or high |
| `failure` | Critical or high findings |
| `error` | The scan failed or a scanner did not run. Never reported as clean. |

Require the check `virtual_plumber/scan` in your branch protection rules to block merging. Settings can also close pull requests above a chosen severity.

## Roles

| | Viewer | Operator | Admin |
|---|:-:|:-:|:-:|
| See repositories, scans and reports | ✓ | ✓ | ✓ |
| Report false positives | ✓ | ✓ | ✓ |
| Start scans | | ✓ | ✓ |
| Review false positives | | own viewers | all |
| Manage users | | own viewers | all |
| Delete scans, activity log, settings | | | ✓ |

All users see the results of all connected repositories.

A viewer's request goes to the operator who created them, then to an admin. An operator's request goes straight to an admin. An admin's decision applies immediately. Approval covers one finding in one repository.

## Running in production

- The app listens on `127.0.0.1` only. Put an HTTPS reverse proxy in front of it and set `TRUSTED_PROXY_COUNT=1` and `ALLOWED_HOSTS`.
- Run it as its own user, on a machine without access to anything it does not need: it processes untrusted code.
- Back up `.env` and `virtual_plumber.db` together, and keep both private. `.env` holds the key that decrypts the credentials in the database.
- Run a single instance. The scan queue and login limits live in memory.

See `SECURITY.md` for the security design and its limits.

## Development

```bash
pip install -r requirements-dev.txt
pytest
```

The tests use a temporary directory and stand-in scanners, so they need neither GitHub nor the real tools.
