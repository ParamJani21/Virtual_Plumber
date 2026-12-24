#!/bin/sh
# Builds ../Virtual-Plumber-Manual.pdf from build.py (text) and img/ (pictures).
# Needs Python with pypdf, Node 22+ and Chrome (CHROME=name of the program).
set -eu
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -r build.py print.mjs img "$work"
target=$PWD/../Virtual-Plumber-Manual.pdf
cd "$work"
python=${PYTHON:-python3}
"$python" build.py > manual.html
node print.mjs "$work"
# Second run: now the page numbers for the contents are known.
"$python" - <<'P'
import json
from pypdf import PdfReader
reader = PdfReader('manual.pdf')
names = {k.lstrip('/'): v for k, v in reader.named_destinations.items()}
json.dump({i: reader.get_destination_page_number(names[i]) + 1 for i, _ in json.load(open('toc.json')) if i in names},
          open('pages.json', 'w'))
P
"$python" build.py pages.json > manual.html
node print.mjs "$work"
mv manual.pdf "$target"
