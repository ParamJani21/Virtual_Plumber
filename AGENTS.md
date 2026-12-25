# VIRTUAL_PLUMBER - Agent Documentation

## Project Overview

**VIRTUAL_PLUMBER** is a Flask-based security scanning orchestration dashboard for GitHub repositories. It automates security scans by integrating multiple security tools (OpenGrep, Trivy, TruffleHog, Snyk) and provides a web dashboard for managing scans and viewing results. 

## WE ARE USING THE OPENGREP, SO DON"T EVER MENTION THE SEMGREP...!

### Key Capabilities
- **GitHub App Integration** - Authenticate and scan repositories via GitHub App
- **SATS (Static Analysis)** - OpenGrep for security vulnerability detection
- **SBOM (Software Bill of Materials)** - Trivy for vulnerable dependencies
- **Secret Scanning** - TruffleHog for detecting exposed secrets, tokens, and credentials
- **Selectable Scan Types** - Choose which scans to run (SATS, SBOM, SECRET, or any combination)
- **Automated PR Scanning** - Automatically scans pull requests when opened/updated
- **GitHub Status Checks** - Real-time commit status on PRs
- **PR Comments** - Posts scan results summary as PR comment
- **Scan History** - View and manage past scan results
- **Export Reports** - Generate HTML reports of scan findings

**Not a library.** Flask web app with Python business logic and a plain JavaScript frontend. No build step.

---

## Quick Start

```bash
./start.sh              # installs what is missing, then http://localhost:5000
venv/bin/pip install -r requirements-dev.txt && venv/bin/pytest
```

API calls need a session cookie and, for changes, the `X-CSRF-Token` header (see `static/common.js:api`).

---

## File Structure

```
├── start.sh, setup.sh          # Install (pinned, checksummed tools in .tools/bin) and start
├── run.py                      # Starts waitress, pull request watcher, update check
├── .env                        # Settings and secrets (see .env.example)
├── app/
│   ├── __init__.py             # App factory, headers, DB upgrade, first admin
│   ├── routes.py               # Pages, scans, history, settings, webhook
│   ├── auth_routes.py          # Login, logout, change password
│   ├── user_routes.py          # User management
│   ├── fp_routes.py            # False positive API
│   ├── vulnerability_routes.py # Vulnerabilities and SBOM API
│   └── feature_routes.py       # Compliance, sample data, private AI
├── auth/
│   ├── decorators.py           # Default-deny access control, CSRF, require_role
│   └── utils.py                # Sessions, audit log
├── modules/
│   ├── sandbox.py, landlock_exec.py   # Scanner isolation
│   ├── scheduler.py            # Scheduled scans, daily backups
│   ├── backup.py, instance.py  # Backups, one process per data directory
│   ├── https.py                # HTTPS for the local network (Caddy)
│   ├── access.py               # Which repositories a user may see
│   ├── github_setup.py         # Creates the GitHub App with one click
│   ├── pr_watcher.py           # Finds pull requests by asking GitHub (outgoing only)
│   ├── control_apis.py         # Scan queue and workflow
│   ├── scanners.py             # Checkout and scanner execution (untrusted input!)
│   ├── findings.py             # Merges scanner output, severities
│   ├── vulnerabilities.py      # Follows findings over all scans: fixed, assigned, accepted
│   ├── inventory.py            # Package list (SBOM), CycloneDX export
│   ├── usage.py                # Looks for imports of each package (untrusted input!)
│   ├── exploits.py             # Attack data: CISA KEV and EPSS, in exploits.db
│   ├── compliance.py           # Evidence report for SOC 2 and ISO 27001
│   ├── sample.py               # Sample data from sample/data.json.gz
│   ├── assistant.py            # Private AI, own network only
│   ├── history.py, overview.py # Read stored results
│   ├── pr_scan_handler.py      # Pull request scans and gating
│   ├── github_status.py, pr_comment.py, repos.py   # GitHub API
│   ├── fp_manager.py           # False positive workflow and suppression
│   ├── settings.py             # Settings and encrypted credentials
│   ├── branding.py             # COMPANY_NAME
│   ├── env_config.py           # .env reader and writer
│   ├── log_safety.py, ratelimit.py, paths.py
├── models/                     # SQLAlchemy models
├── utils/                      # Encryption, fingerprints
├── validators/                 # Input validation
├── templates/, static/         # Frontend: app.css, common.js, one script per page
├── tests/
├── logs/app.log
├── logs/tool-output/{scan_id}/merged.json
└── tmp/                        # Checkouts, removed after each scan
```

---

## Scan Types

| Type | Tool | Description |
|------|------|-------------|
| `sats` | OpenGrep | Static code analysis |
| `sbom` | Trivy | Vulnerable dependencies |
| `secret` | TruffleHog | Secret scanning |
| `config` | Trivy (`trivy-config` in results) | Docker, Terraform, Kubernetes, Helm, CloudFormation. No network! |
| `snyk` | Snyk | Code and dependencies, needs `SNYK_TOKEN` |

A tool that is missing (`skipped`) or fails (`failed`) does not stop the others, but marks the scan incomplete.

---

## Core Workflow

```
1. QUEUE    -> queue_scan() creates a ScanHistory row, a thread pool runs it
2. CHECKOUT -> one commit into tmp/scan-*/repo, .git and scanner settings removed
3. SCAN     -> the selected tools, one after another
4. MERGE    -> findings.merge_findings()
5. SAVE     -> logs/tool-output/{scan_id}/merged.json
                (and sbom.json: all packages, branch scans only)
6. CLEANUP  -> the checkout is always removed
7. TRACK    -> vulnerabilities.record_scan() (branch scans only)
```

---

## PR Scanning (Automated)

`pr_watcher.py` asks GitHub for open pull requests every `PR_CHECK_SECONDS` and queues a scan of `refs/pull/N/head` for each new commit or target branch, verified against the announced commit. The app must keep working without any incoming connection. A scan in which a tool failed is repeated after 35 minutes, 3 attempts in total. The webhook is optional.

The merge base is scanned too, and `findings.mark_new()` sets `new` on what the pull request adds. Without a comparison every finding counts.

| Status | When |
|--------|------|
| `pending` | Scan running |
| `failure` | New critical or high findings |
| `error` | Scan failed, or a scanner did not run |
| `success` | Everything ran, nothing new that is critical or high |

Accepted false positives do not count. One comment per pull request is updated. It lists counts only, never files or messages.

---

## 🔍 VIRTUAL_PLUMBER Security Scan Results

| Severity | File | Line | Finding |
|:---------|:-----|:-----|:--------|
| CRITICAL | `csai_key.pem` | 1 | Detected Private Key |
| MEDIUM | `test.py` | 13 | Formatted Sql Query |
...
```

---

## GitHub App Authentication

`github_setup.py` creates the App with GitHub's manifest flow: the browser takes the permissions to GitHub and returns to `/github/app-created` with a code that is exchanged once for the key. `state` ties it to the admin's session, and a connected App is never replaced this way. Credentials can also be entered in Settings. They are stored encrypted, or read from `.env` (`GITHUB_APP_ID`, `GITHUB_PRIVATE_KEY`). `repos.get_repo_token()` returns the token of the installation that covers a repository.

Permissions: contents read, commit statuses write, pull requests write.

---

## Running Tools

The app runs on Linux or inside WSL. Use `scanners.run_scanner()` for every tool that reads repository content (isolated), and `scanners.run_tool()` for other commands: argument list, no shell, minimal environment, timeout.

---

## Data Structures

`merged.json` holds `scan_id`, `timestamp`, `repo_owner`, `repo_name`, `repo_branch`, `commit`, `is_pr_scan`, `pr_number`, `baseline` (compared commit or null), `scan_types`, `tools` (status per tool), `summary` and `findings`.

```json
{
  "id": "1", "file": "app/views.py", "line": 5, "type": "code_issue",
  "title": "Subprocess Shell True", "message": "...", "severity": "HIGH",
  "category": "code", "cwe": ["CWE-78"], "sources": ["opengrep"],
  "snippet": "...", "fingerprint": "...", "details": {}
}
```

Severities: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`. Categories: `code`, `dependencies`, `secrets`, `config`. Suppression is applied when results are read, not stored.

---

## Debugging

```bash
tail -f logs/app.log
sqlite3 virtual_plumber.db "SELECT scan_id, scan_status, summary FROM scan_history ORDER BY id DESC LIMIT 5;"
```

---

## Rules for Changes

1. **New routes are private.** Add `require_role` where viewers must not go. Never add to `PUBLIC_ENDPOINTS` without a reason.
2. **Check ownership, not just the role**, and answer 404 outside the user's scope. Anything about a repository goes through `modules/access.py`.
3. **Repository content is hostile**: names, files, PR titles and scanner output.
4. **Frontend**: build elements with `h()`. No `innerHTML`, inline scripts, inline styles or `onclick` attributes, the CSP blocks them.
5. **Never store or log a found secret** or a credential.
6. **A failed scanner is not a clean result.** It must not mark a vulnerability as fixed either. `partial` means Trivy could not resolve Maven projects.
7. **Call `create_app()` once**, it runs startup cleanup. Background code receives the app.
8. **Show the company with `branding.company_name()`**, never a fixed name.
9. **Usage is a hint.** `not_found` may sort and filter, never hide, close or lower a severity. When in doubt, `usage.py` says `unknown`.
10. **The AI stays private.** Only loopback and private addresses, no secrets in questions, answers are shown as text and nothing acts on them.
11. **Sample data never counts as evidence.** Check `sample.is_sample()` where numbers leave the app.
12. **Attack data sorts, it never changes a severity.** Download complete lists, never ask a service about single vulnerabilities.
13. **Keep the PDF manual current.** Every new feature gets its text, user story and picture in `docs/manual-source/`, then run `make.sh` there.

---

## Environment Variables

See `.env.example`. `COMPANY_NAME` sets the branding.

---

## API Endpoints

| Endpoint | Method | Role |
|----------|--------|------|
| `/api/me`, `/api/overview`, `/api/repos` | GET | All |
| `/api/history`, `/api/history/<scan_id>`, `/api/export-report` | GET | All |
| `/api/history/delete` | POST | Admin |
| `/api/branches/<repo_id>` | GET | Operator, admin |
| `/api/repos/scan`, `/api/repos/scan-all` | POST | Operator, admin |
| `/api/users`, `/api/users/<id>` | GET, POST, PUT, DELETE | Operator, admin |
| `/api/fp/requests`, `/api/fp/requests/<id>` | GET, POST | All, scoped |
| `/api/fp/requests/<id>/approve`, `/reject` | POST | Operator, admin |
| `/api/fp/requests/<id>/revert` | POST | Admin |
| `/api/vulnerabilities`, `/<id>`, `/export` | GET | All, scoped |
| `/api/vulnerabilities/update` | POST | All: comment. Operator, admin: assign, state. Admin: accept risk |
| `/api/sbom`, `/package`, `/export` | GET | All, scoped |
| `/api/vulnerabilities/<id>/explain` | POST | All, scoped |
| `/api/compliance`, `/report` | GET | Admin |
| `/api/sample-data`, `/api/settings/ai`, `/api/settings/exploits` | POST | Admin |
| `/api/activity`, `/api/activity/users` | GET | Admin |
| `/api/backup` | POST | Admin |
| `/api/settings`, `/github`, `/github/app`, `/pr-scan`, `/schedule`, `/deadlines`, `/network` | GET, POST | Admin |
| `/github/webhook` | POST | HMAC signature, optional |

---

## Operator-Viewer Parent-Child Relationship

The system enforces a strict parent-child hierarchy between Operators and the Viewers they create.

### User Model (`models/database.py`)

The `User` model has a `created_by_id` field (FK → `users.id`) that tracks which user created this user. This creates the parent-child relationship:

```python
creator = db.relationship('User', remote_side='User.id', backref=db.backref('created_users', lazy='dynamic'))
# user.creator → the user who created this user
# user.created_users → users created by this user (e.g., operator.created_users = their viewers)
```

### Role Hierarchy & Scope

| Role | Can create | Sees in user list | Can edit/delete |
|------|-----------|-------------------|-----------------|
| **Admin** | admin, operator, viewer | All users | Any user |
| **Operator** | viewer only | Admins + their own viewers | Only their own viewers |

### FP (False Positive) Routing

When a viewer submits a false positive request, it is routed based on who created them:

1. **Viewer's FP** → Goes to **their parent operator** (the operator who created them via `created_by_id`)
2. **If viewer has no parent operator** → Falls back to the first active operator who can see the repository, then first admin
3. **Operator's FP** → Goes directly to `PENDING_ADMIN` (skips operator review, as before)
4. **Admin's FP** → Immediately `APPROVED_FP` (as before)

### Enforcement Points

- `modules/fp_manager.py:_visible()` - which requests a user can see
- `modules/fp_manager.py:_reviewable()` - which requests a user can decide on now
- `modules/fp_manager.py:_assign_operator()` - routing of viewer requests
- `app/user_routes.py:can_manage()` - who can edit or delete whom
- `app/user_routes.py:ASSIGNABLE_ROLES` - who can assign which role

Admins also review requests whose operator was deleted, disabled, demoted or can no longer see the repository.

---

## Auto-Update Feature

When started from a terminal, `run.py:check_for_updates()` offers to fast-forward to the latest `main`. It never discards local work: if a fast-forward is not possible, nothing changes.
