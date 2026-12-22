# Accounts put in the wrong group, 22 December 2026

Helix 7 groups the accounts it finds by who they probably belong to. This run
asks how often it groups accounts that do not belong together.

## Result

| | |
|---|---|
| Accounts | 1,984, found under the names of 10 organisations |
| Pairs of accounts from two different organisations' names | 1,763,516 |
| Pairs Helix tied by mistake | **0** |
| Accounts it put in a group, within one name | 26, in 10 groups |

Most accounts say too little to be tied to anything, and Helix says so.

## Method

- **Names:** mozilla, debian, wikipedia, unicef, greenpeace, spotify,
  duolingo, raspberrypi, netflix and blender. Organisations only: no private
  person was looked up. Each is scanned in the quick mode, which asks the
  best-known sites (about 860), not all 23,500.
- **Across names:** the accounts found under two different names have
  different owners, so any tie between them is a mistake. Every pair is
  compared by the same code a scan uses.
- **Within a name** there is no list of who owns what, so those groups are
  not scored. They were read by hand, and are below.
- Script: `bench/group_run.py`. `python -m bench.group_run --out DIR`.

## What the test found first

The first run of the day, before the fixes below, tied 39 pairs by mistake.
A profile that named its own Twitter handle was tied to any Twitter account
found, not only to the one with that handle. That was fixed. Reading the
groups by hand found one more: two forums had drawn the same picture from the
first letter of the name, and Helix took it for a shared picture. That was
fixed too, and the numbers above are from a new run after both fixes. The
same ten names were used before and after, so a new set of names could show
mistakes that these did not.

## The groups within a name

"Probably" groups, tied by a link or by the same own site:

| Name | Accounts |
|---|---|
| debian | Dev.to and the archived Twitter page it links to |
| duolingo | Contra and Threads |
| mozilla | Mastodon and Open Collective |
| netflix | Contra, Open Collective, pixelfed.social and Snapchat |

"May be" groups, where the profiles give the same full name or bio:

| Name | Accounts |
|---|---|
| greenpeace | Mastodon, Vimeo, Refind, Substack and Vero (Mastodon and Vimeo also give the same own site) |
| greenpeace | Flickr and Flipboard (the same full name, not the organisation's) |
| mozilla | HackerEarth, Microsoft Learn and Steam |
| netflix | AudioJungle and ThemeForest |
| raspberrypi | Flickr and a Steam group |
| unicef | Hugging Face and MySpace |

A profile can claim any name or site. An account that gives an organisation's
site as its own is not proof that the organisation runs it, which is why every
group is shown with its reason.

## What this does not show

- A full scan. The sites outside the quick mode were not part of this run.
- How many accounts of one owner Helix fails to group. It is cautious, so
  there will be many.
- People with common names, where two strangers can share a full name.
- Accounts made to look like someone else's.

`summary.json` has the counts for each name. The profiles themselves are not
published, because many accounts under an organisation's name belong to
private people.
