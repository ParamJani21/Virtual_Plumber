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

1. Create a GitHub App with these repository permissions: **Contents** read, **Commit statuses** read and write, **Pull requests** read and write. Turn its webhook off.
2. Install the App on your repositories.
3. In the dashboard, open **Settings** and enter the App ID and private key.

### Nothing is exposed to the internet

The dashboard only makes outgoing connections, so it can stay on a private network. It asks GitHub for new and updated pull requests every 2 minutes (`PR_CHECK_SECONDS`). Pull requests last updated before the first check are left alone until they change.

It connects to GitHub, and Trivy downloads its vulnerability database and looks up Java dependencies at Maven Central (`TRIVY_OFFLINE=true` stops the lookups). Your code stays on the machine unless you enter a Snyk token, which sends code to Snyk.

If GitHub can reach your server, a webhook to `/github/webhook` with a secret of at least 16 characters makes scans start immediately. It is optional and refuses every request until a secret is set.

### Pull request results

| Commit status | Meaning |
|---------------|---------|
| `success` | Every scanner ran, nothing new that is critical or high |
| `failure` | New critical or high findings |
| `error` | The scan failed or a scanner did not run. Never reported as clean. |

Only findings the pull request adds count. The commit it branched off is scanned with the same tools to tell them apart; if that fails, every finding counts. Settings can switch this off.

Require the check `virtual_plumber/scan` in your branch protection rules to block merging. Settings can also close pull requests above a chosen severity.

## Roles

| | Viewer | Operator | Admin |
|---|:-:|:-:|:-:|
| See repositories, scans and reports | granted | granted | all |
| Report false positives | ✓ | ✓ | ✓ |
| Start scans | | granted | all |
| Review false positives | | own viewers | all |
| Manage users | | own viewers | all |
| Delete scans, activity log, settings | | | ✓ |

Choose each user's repositories under **Users**: selected ones, or all including future ones. New users see nothing until you do. Operators can only pass on repositories they can see themselves. Accounts from before this feature keep access to everything, so review them once after upgrading.

A viewer's request goes to the operator who created them, then to an admin. An operator's request goes straight to an admin. An admin's decision applies immediately. Approval covers one finding in one repository.

## Running in production

- The app listens on `127.0.0.1` only. To let colleagues on your network in, put an HTTPS reverse proxy in front of it and set `TRUSTED_PROXY_COUNT=1` and `ALLOWED_HOSTS`.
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
