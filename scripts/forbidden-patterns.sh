#!/usr/bin/env sh
# Fails when the code contains patterns behind the project invariants in CONTRIBUTING.md:
# no telemetry, no cookie-database access, no evasion features. Run by CI (job forbidden-patterns).
#
# The patterns are deliberately narrow: the `Cookie` request header, session cookies handed over by
# the extension and captcha *detection* are legitimate and must not match. If a match is a false
# positive, narrow the pattern here in the same pull request and say why.
set -eu
cd "$(dirname "$0")/.."

# Telemetry: reporting usage to anyone.
telemetry='telemetry|phone[-_ ]?home'
# Cookie databases: reading browser cookie or credential stores directly.
cookie_db='cookies\.sqlite|binarycookies|Network[/\\]Cookies|Login Data|Local State'
# Evasion: hiding automation or defeating bot defences.
evasion='anti[-_ ]?detect|undetect(ed|able)|stealth|fingerprint[-_ ]?(spoof|random)|(solve|bypass)[-_ ]?captcha|captcha[-_ ]?(solv|bypass)'

status=0
# Untracked files are searched too, so a local run also sees work not committed yet.
for pattern in "$telemetry" "$evasion"; do
    if git grep --untracked -nIiE "$pattern" -- crates; then
        status=1
    fi
done
# Browser store file names are case-specific; matching them exactly keeps phrases such as
# "local state" in ordinary comments from tripping the check.
if git grep --untracked -nIE "$cookie_db" -- crates; then
    status=1
fi
if [ "$status" -ne 0 ]; then
    echo "forbidden-patterns: the lines above match a project invariant (see CONTRIBUTING.md)." >&2
fi
exit "$status"
