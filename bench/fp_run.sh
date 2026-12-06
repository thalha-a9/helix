#!/usr/bin/env bash
# bench/fp_run.sh NAME TOOLS_DIR OUT_DIR
# Runs each username tool on one made-up name, one after another, in its
# documented full mode, and keeps the raw output. Install the tools first:
#   python3 -m venv TOOLS_DIR/v-sherlock-project && TOOLS_DIR/v-sherlock-project/bin/pip install sherlock-project
#   python3 -m venv TOOLS_DIR/v-maigret && TOOLS_DIR/v-maigret/bin/pip install maigret
#   git clone https://github.com/p1ngul1n0/blackbird TOOLS_DIR/blackbird
#   python3 -m venv TOOLS_DIR/v-blackbird && TOOLS_DIR/v-blackbird/bin/pip install -r TOOLS_DIR/blackbird/requirements.txt
#   python3 -m venv TOOLS_DIR/v-consensus && TOOLS_DIR/v-consensus/bin/pip install "consensus-osint[modules]"
#   pip install helix-osint
# Then: python -m bench.fp_compare OUT_DIR
set -u
N="$1"; B="$2"; O="$3/$N"; mkdir -p "$O"; cd "$O"
t() { local tool=$1; shift; local s=$(date +%s); timeout 3600 "$@" > $tool.out 2> $tool.err; echo "$tool exit=$? seconds=$(( $(date +%s)-s ))" >> times.txt; }
t helix     helix-osint -u "$N" --all --json --no-browser
"$B/v-sherlock-project/bin/python" -c "import json,os,sherlock_project as s; d=json.load(open(os.path.join(os.path.dirname(s.__file__),'resources','data.json'))); print(len([k for k in d if not k.startswith('\$')]))" > sherlock.sites
t sherlock  "$B/v-sherlock-project/bin/sherlock" "$N" --print-found --no-color --timeout 15 --folderoutput "$O/sherlock"
t maigret   "$B/v-maigret/bin/maigret" "$N" -a --no-color --no-progressbar -J simple --folderoutput "$O/maigret"
( cd "$B/blackbird" && s=$(date +%s); timeout 3600 ../v-blackbird/bin/python blackbird.py -u "$N" --json > "$O/blackbird.out" 2> "$O/blackbird.err"
  echo "blackbird exit=$? seconds=$(( $(date +%s)-s ))" >> "$O/times.txt"; mkdir -p "$O/blackbird"; cp -r results/* "$O/blackbird/" 2>/dev/null )
t consensus "$B/v-consensus/bin/consensus" user "$N" --full -q -o "$O/consensus.json"
echo done >> times.txt
