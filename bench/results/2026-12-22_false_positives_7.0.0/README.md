# Helix 7.0.0 on the same six made-up names, 22 December 2026

The six names of the 5 December run (`../2026-12-05_false_positives/`), a
cloud server, Helix 7.0.0 with `--all --json --no-browser`, as shipped
otherwise. The run uses the daily list as shipped with 7.0.0, which includes
the 340 rules that the daily check learned again for broken sites.

| Name | Sites asked | Clear answers | Accounts reported | Time |
|---|---|---|---|---|
| 59kik9bygp42 | 23,492 | 21,440 | **0** | 248 s |
| nz0l0zdplc1s | 23,492 | 21,466 | **0** | 259 s |
| q71abkoq5nfy | 23,492 | 21,451 | **0** | 237 s |
| vlpq2hi6m7xi | 23,492 | 21,471 | **0** | 236 s |
| vy2kunsexa0y | 23,492 | 21,445 | **0** | 249 s |
| wkhxzlaije5d | 23,492 | 21,455 | **0** | 232 s |

No account was reported for any of the six names. Helix took 244 s a name on
average, against 222 s with 6.0.0, which asked 23,320 sites. The two runs were
on different days, so the times are not a like for like comparison.

The other tools were not run again: their numbers are from 5 December.
Raw output: `helix_7.0.0_raw.tar.gz`.
