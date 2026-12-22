# Real accounts found, 22 December 2026

The other half of the false-account benchmark: how many accounts that really
exist each tool finds.

## Result

| Tool | Version | Real test accounts found | Share | Sites where it also "found" a made-up name |
|---|---|---|---|---|
| Helix | 7.0.0 | 206 of 254 | 81% | **0** |
| Sherlock | 0.16.2 | 228 of 254 | 90% | 16 |
| Maigret | 0.6.7 | 217 of 254 | 85% | 1 |

Helix finds fewer real accounts than Sherlock and Maigret on the sites all
three cover. It is the only one that reported no account for a made-up name
on any of them. 13 of the 254 accounts were found by Helix alone.

## Method

The same as on 17 December (`../2026-12-17_real_accounts/`):

- **Sites:** the 383 sites that all three databases cover, matched by profile
  address.
- **Accounts:** for each site, the test account Sherlock's database publishes
  for it. No one's private account was used.
- **Each tool** was asked for that account on that site alone, and for a
  made-up name of the same length. A find counts only where the tool did not
  also "find" the made-up name.
- **Left out:** 129 sites where no tool found the test account that way.
- **As shipped:** Helix with its daily list, control probe, second attempts
  and local verifier; Sherlock with `--timeout 15`; Maigret with `-a`. One
  cloud server.
- Script: `bench/recall_run.py`. Every site and answer: `results.json.gz`.

## Two runs

These numbers are from the second run of the day. During the first, Helix's
grouping benchmark ran on the same server, and some accounts Helix missed were
found when it asked again. All three tools were then run again with nothing
else on the machine. The first run gave Helix 203, Sherlock 228 and Maigret
216 of 254, with made-up names "found" on 0, 15 and 1 sites
(`results_first_run.json.gz`).

Sherlock found 210 of 254 on 17 December and 228 now. We did not look into
why.

## Why Helix misses some

The 51 accounts Helix missed in the first run were asked for once more, one
by one:

| | Accounts |
|---|---|
| A bot check, a refusal, or no clear answer for a made-up name | 21 |
| Found this time, 3 of which the local verifier then dropped | 12 |
| The rule Helix has for the site says there is no such account | 11 |
| Switched off by the daily check | 7 |

The first and last groups are the price of reporting nothing that cannot be
checked. The 11 are rules to improve.

## What this does not show

- Sites only one or two of the tools cover. Helix asks about 23,500 sites,
  Sherlock about 480.
- Other networks. Bot checks and refusals depend on where a scan runs from.
