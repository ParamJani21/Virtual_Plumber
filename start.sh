#!/bin/sh
# Installs whatever is missing, then starts the dashboard.
cd "$(dirname "$0")" || exit 1
if ! ./setup.sh; then
    [ -x venv/bin/python ] || exit 1
    echo 'Setup is incomplete. Starting anyway; scans that need a missing tool are marked incomplete.'
fi
exec venv/bin/python run.py
