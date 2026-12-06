# False positives on made-up usernames, 5 to 6 December 2026

A username of 12 random lower-case letters and digits has no account
anywhere. Every account a tool reports for one is a false positive. We ran
five username tools on six such names and counted what each reported.

## Result

| Tool | Version | Sites asked per name | Made-up names run | False accounts reported | Per name (average) | Time per name (average) |
|---|---|---|---|---|---|---|
| Helix | 5.0.0 | 16,223 | 6 | **0** | 0.0 | 264 s |
| Helix | first pass, development code (said 4.4.0) | 16,223 | 6 | **0** | 0.0 | 275 s |
| Sherlock | 0.16.2 | 481 | 6 | **44** | 7.3 | 16 s |
| Maigret | 0.6.7 | 15,661 | 6 | **200** | 33.3 | 231 s |
| Blackbird | git main, 5 December 2026 | 691 | 6 | **1** | 0.2 | 39 s |
| Consensus | 0.4.13 | 9,390 checks | 6 | **43** | 7.2 | 970 s |

The false accounts come from a few sites that say "found" for any name, so
they repeat name after name: Sherlock's 44 come from 9 sites, Maigret's 200
from 39 sites, Consensus's 43 from 10 sites, Blackbird's 1 from 1 site.

Helix asked those sites too. In the first pass its control probe threw out 58
hits over the six names (8 to 13 per name): 54 from sites that also "found" usernames that
cannot exist, 4 that did not show up again on a second fetch. They are
counted under "unanswered" with that reason, not reported as accounts.

Helix was run again on the same six names and the same server on 6 December
with the release code, 5.0.0: 0 accounts again, 60 hits thrown out by the
probe, 264 s a name. Its raw output is `helix_5.0.0_raw.tar.gz`.

## Names

59kik9bygp42, vlpq2hi6m7xi, vy2kunsexa0y, wkhxzlaije5d, q71abkoq5nfy,
nz0l0zdplc1s. Made at random before any tool ran. A seventh name
was started but not finished in time; it is left out, not counted as zero.

## How each tool was run

One cloud server, one tool at a time, the same network for all. Each tool in
its documented full mode, with its defaults otherwise. The script is
`bench/fp_run.sh`; the counter is `bench/fp_compare.py`.

    helix-osint -u NAME --all --json --no-browser
    sherlock NAME --print-found --no-color --timeout 15
    maigret NAME -a --no-color --no-progressbar -J simple
    python blackbird.py -u NAME --json
    consensus user NAME --full -q -o consensus.json

How a reported account is counted:

- Helix: `accounts` in its JSON.
- Sherlock: lines starting `[+]`.
- Maigret: entries with status "Claimed", leaving out "similarSearch" sites,
  which is how Maigret counts its own "returned N accounts".
- Blackbird: entries with status "FOUND" in its JSON report for that name.
  With no report, its "No accounts were found" line counts as 0.
- Consensus: findings with status "found".

"Sites asked" is what each tool says it asked: Helix's `attempted`, Sherlock's
site list size, Maigret's "Starting a search on top N sites", Blackbird's
"(x/y)" counter, and the sum of Consensus's result counts (it counts checks,
some of them not sites).

## What this does not show

- Recall. Made-up names say nothing about how many real accounts a tool
  finds. `bench/ACCURACY.md` covers that for Helix.
- Other networks. Sites answer a cloud server differently from a home
  connection. Many Consensus checks ended in errors here, which may lower its
  count.
- Sites Helix does not ask. Helix leaves out 1,053 sites that failed its
  daily check (the list is public on the status page), so part of its result
  comes from not asking sites known to answer badly.
- Speed per site. The tools ask different numbers of sites, and Helix
  fetches every hit again with three made-up names. `speed.md` measures what
  that costs: about 30 seconds a name. With the re-checks off, Helix asks
  about 68 sites a second, level with Maigret, and reports 6 to 9 false
  accounts a name.

## Files

- `table.md`: the table above.
- `results.json`: per name and per tool: time, exit code, sites asked, and
  every account reported.
- `raw_outputs.tar.gz`: each tool's own output for each name, as written.
- `helix_5.0.0_raw.tar.gz`: the 5.0.0 run.
- `speed.md`, `speed_raw.tar.gz`: Helix with and without its re-checks.
