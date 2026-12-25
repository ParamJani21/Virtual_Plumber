# Virtual Plumber

Self-hosted security dashboard for GitHub repositories. It scans branches and pull requests for insecure code, vulnerable dependencies and leaked secrets, follows every vulnerability until it is fixed, lists all third-party packages (SBOM), reports back to GitHub, and routes false positives through a review.

| Scan | Tool | Finds |
|------|------|-------|
| `sats` | OpenGrep | Insecure code patterns |
| `sbom` | Trivy | Dependencies with known vulnerabilities, and the list of all packages |
| `config` | Trivy | Unsafe settings in Docker, Terraform, Kubernetes, Helm and CloudFormation files |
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

Sign in and select **Connect GitHub**. GitHub asks you twice: to create the App, and to choose its repositories. The key is stored encrypted by itself.

For an organisation, use **Settings → Connect GitHub** and enter its name. To use an App you created yourself, enter its App ID and private key in **Settings**. It needs these repository permissions: **Contents** read, **Commit statuses** read and write, **Pull requests** read and write. No webhook is needed.

### Nothing is exposed to the internet

The dashboard only makes outgoing connections, so it can stay on a private network. It asks GitHub for new and updated pull requests every 2 minutes (`PR_CHECK_SECONDS`). Pull requests last updated before the first check are left alone until they change.

It connects to GitHub, and Trivy downloads its vulnerability database and looks up Java dependencies at Maven Central (`TRIVY_OFFLINE=true` stops the lookups). Once a day it downloads two public lists of attacked vulnerabilities. Your code stays on the machine unless you enter a Snyk token, which sends code to Snyk.

If GitHub can reach your server, a webhook to `/github/webhook` with a secret of at least 16 characters makes scans start immediately. It is optional and refuses every request until a secret is set.

### Pull request results

| Commit status | Meaning |
|---------------|---------|
| `success` | Every scanner ran, nothing new that is critical or high |
| `failure` | New critical or high findings |
| `error` | The scan failed or a scanner did not run. Never reported as clean. |

Only findings the pull request adds count. The commit it branched off is scanned with the same tools to tell them apart; if that fails, every finding counts. Settings can switch this off.

Require the check `virtual_plumber/scan` in your branch protection rules to block merging. Settings can also close pull requests above a chosen severity.

### Scheduled scans

The default branch of every repository is scanned every night at 02:00 once GitHub is connected. Change or stop this under **Settings**. This finds vulnerabilities published after the code was written. A run missed while the app was off is made up for at the next start.

## Vulnerabilities

**Vulnerabilities** follows what the scanners find on your branches from scan to scan. Hundreds of findings become a work list: all advisories of a package are one task, "Update lodash to 4.18.0", and so are several reports about one line of code.

- Each task has a severity, owner, state and deadline. Deadlines per severity are set under **Settings**.
- A vulnerability is closed by the next scan that no longer finds it, never by hand. A scanner that failed or was not selected closes nothing. If it returns, it is reopened with its history.
- Admins can accept a risk with a reason and an end date, at most a year ahead. It then counts as open again.
- Accepting a risk does not change scan results or pull request checks.

## Packages (SBOM)

**SBOM** lists every third-party package of the latest dependency scan of each branch: versions, licence if stated, direct or indirect, where it is used, what brings it in, and the update that fixes it. Export it as CycloneDX 1.5 or CSV.

Exact versions come from lock files. The page names files that could not be listed completely, such as a `package.json` without a lock file. Development packages are included and marked.

Each scan also looks for imports of every package in the code. Packages without one are marked **No use found** and listed after the others of the same severity. This is a hint, not proof: nothing is hidden or closed because of it. It works for JavaScript, Python, Go and Rust; for Java, Ruby and PHP only a found import is reported.

Vulnerabilities that are used in real attacks come first. Two public lists are downloaded once a day for this: CISA KEV and EPSS. They change the order, not the severity, and can be turned off under **Settings → Attack data**.

## Try it without GitHub

On a new installation, **Try it with sample data** fills the dashboard with a pretend company: results of the real scanners for a test project. One click removes it again.

## Compliance evidence

**Compliance** (admins) sorts what the dashboard recorded by the controls of SOC 2 and ISO/IEC 27001:2022 it supports, for any period, and downloads it as a report. It also lists gaps, such as repositories without a scan. It is evidence for an auditor, not a certificate. The checksum of every report is kept in the activity log.

## Private AI (optional)

An AI model on your own computer or network can explain a vulnerability and its fix. Install [Ollama](https://ollama.com), run `ollama pull qwen2.5-coder:7b` and turn it on under **Settings → Private AI**. LM Studio, llama.cpp and vLLM work too. Addresses on the internet are refused, and the code around a found secret is never included.

## Roles

| | Viewer | Operator | Admin |
|---|:-:|:-:|:-:|
| See repositories, scans and reports | granted | granted | all |
| Report false positives, comment | ✓ | ✓ | ✓ |
| Start scans | | granted | all |
| Assign vulnerabilities, set in progress | | granted | all |
| Ask the private AI | ✓ | ✓ | ✓ |
| Accept risks, set deadlines, compliance reports, sample data | | | ✓ |
| Review false positives | | own viewers | all |
| Manage users | | own viewers | all |
| Delete scans, activity log, settings | | | ✓ |

Choose each user's repositories under **Users**: selected ones, or all including future ones. New users see nothing until you do. Operators can only pass on repositories they can see themselves. Accounts from before this feature keep access to everything, so review them once after upgrading.

A viewer's request goes to the operator who created them, then to an admin. An operator's request goes straight to an admin. An admin's decision applies immediately. Approval covers one finding in one repository.

## Running in production

- The app listens on `127.0.0.1` only. To let colleagues on your network in, turn on **Settings → Office network**. The dashboard is then also at `https://<name or address>:8443`, without a restart. (`LAN_HOST` in `.env` does the same for automatic installations.)
  - Set `HTTPS_CERT` and `HTTPS_KEY` to use your company's certificate. Otherwise a private authority is created in `.https/`; download its certificate in Settings for the devices that should trust it. Never share the other files in `.https/`.
  - Open the port in the machine's firewall for your network only. Ports below 1024 need extra rights.
  - With your own reverse proxy instead, set `TRUSTED_PROXY_COUNT=1` and `ALLOWED_HOSTS`.
- Scanners run isolated from the app's files with bubblewrap, or with Linux's Landlock where that is not possible. Settings shows which. Still run the app as its own user: it processes untrusted code.
- `.env` and the database are backed up daily to `backups/`, and the last 14 are kept. Set `BACKUP_DIR` to a folder on another disk. A backup contains the key and the credentials it decrypts: keep it as private as the originals. Scan results are not included. To restore, stop the dashboard and run `venv/bin/python scripts/restore_backup.py <file>`.
- Run a single instance. The scan queue and login limits live in memory.

See `docs/Virtual-Plumber-Manual.pdf` for the illustrated manual with user stories (built by `docs/manual-source/make.sh`), and `SECURITY.md` for the security design and its limits.

## Development

```bash
pip install -r requirements-dev.txt
pytest
```

The tests use a temporary directory and stand-in scanners, so they need neither GitHub nor the real tools.

## License

Copyright (C) 2026 Param Jani

Virtual Plumber is free software under the [GNU Affero General Public License, version 3](LICENSE) only (`AGPL-3.0-only`). You may use, change and share it. If you share a changed version, or let others use it over a network, you must offer them its source code under the same license. It comes without any warranty.

`setup.sh` downloads the scanners and the OpenGrep rules from their own projects. They are not part of this repository and have their own licenses. The license of the rules does not allow selling a product or service whose value comes mainly from them.
