# What the re-checks cost, 6 December 2026

The same server as the false-positive run, two of its made-up names, Helix
4.4.0 with `--all --json --no-browser`, each name twice: once as shipped and
once with the re-checks turned off (`--no-control --no-recover`: no control
probe on hits, no second pass over sites that gave no clear answer).

| Name | Mode | Time | Clear answers | Accounts reported (all false) |
|---|---|---|---|---|
| 59kik9bygp42 | re-checks off | 244 s | 15,005 | 9 |
| 59kik9bygp42 | as shipped | 270 s | 15,141 | **0** |
| vlpq2hi6m7xi | re-checks off | 236 s | 15,005 | 6 |
| vlpq2hi6m7xi | as shipped | 270 s | 15,136 | **0** |

16,223 sites asked each time.

- The re-checks cost about 30 seconds a name (12 %).
- They turn 6 to 9 false accounts into 0, and give about 130 more clear
  answers (the second pass).
- With them off, Helix asks about 68 sites a second; Maigret 0.6.7 asked
  15,661 sites in 231 s on average, also about 68 a second. Per site the two
  are level; Helix asks 562 more sites.

One run of each, one network. Raw JSON in `speed_raw.tar.gz`.
