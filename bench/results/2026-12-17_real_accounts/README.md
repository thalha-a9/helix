# Real accounts found, 17 December 2026

The other half of the false-positive benchmark: how many accounts that
really exist each tool finds.

## Result

| Tool | Version | Real test accounts found | Share | Sites where it also "found" a made-up name |
|---|---|---|---|---|
| Helix | 6.0.0 | 204 of 254 | 80% | **0** |
| Sherlock | 0.16.2 | 210 of 254 | 83% | 38 |
| Maigret | 0.6.7 | 219 of 254 | 86% | 2 |

Helix finds slightly fewer real accounts than Sherlock and Maigret, and is
the only one of the three that reported no account for a made-up name on
any of these sites.

## Method

- **Sites:** the 389 sites that Sherlock's, Maigret's and Helix's databases
  all cover, matched by profile address.
- **Accounts:** for each site, the test account Sherlock's database
  publishes for it (`username_claimed`), put there by the Sherlock project.
  No one's private account was used.
- **Each tool** was asked for that account on that site alone, and, on the
  same sites, for a made-up name of the same length. A tool's "found" counts
  only where it did not also "find" the made-up name: on a site that says
  "found" for any name, a find proves nothing.
- **Left out:** 135 sites where no tool found the test account that way.
  The account has probably been deleted, or the site refuses this network.
- **As shipped:** Helix with its daily switched-off list, control probe,
  second attempts and local verifier; Sherlock with `--timeout 15`; Maigret
  with `-a`. One cloud server, 17 December
  2026. Helix was run again the same day with the 6.0.0 verifier fixes;
  Sherlock and Maigret from the run earlier that day.
- Script: `bench/recall_run.py`. Every site, account, made-up name and
  answer is in `results.json.gz`.

## Why Helix misses some

Of the 50 real accounts Helix missed, 8 are on sites its daily check had
switched off (dead or broken on three checks in a row), which a scan does
not ask. Most of the rest:

- **Bot checks and refusals** from this network (Medium, Linktree,
  Instagram and others), counted by Helix as "no clear answer", never as
  "no account".
- **The rule Helix kept for a site** says "no" where another database's
  rule finds the account. Helix 6.0.0 keeps every database's rule for a
  site and lets the daily site check pick the one that proves itself; that
  starts with the first daily check of 6.0.0 and is not in these numbers.
- **Status-code sites whose pages do not show the user's name.** Helix
  accepts a status-code "found" only when the page names the user. That
  rule costs some real accounts and is part of why Helix reports none for
  made-up names.

Before 6.0.0's verifier fixes, the same run found 194 (76%): the local
verifier had dropped real profiles that moved to a subdomain named after
the user (Gumroad), moved to the site's new address (IFTTT), sat on hosts
it listed as login walls (Codecademy, Kaggle), or carried stray "not found"
wording (Clubhouse). It now trusts the control probe for those.

## What this does not show

- Sites only one or two of the tools cover. Helix asks about 23,000 sites,
  Maigret about 15,700 (it updates its list when it runs), Sherlock about 480.
- Other networks. Bot checks and refusals depend on where a scan runs from.
