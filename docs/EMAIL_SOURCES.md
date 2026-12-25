# Email sources

With an email address, Helix asks public places that record addresses. Each
one learns which address was looked up. The owner of the address is not told.
`--no-directories` skips all of them.

## Who could have written it

**The owner:** the place confirmed the address before showing it, or gave it
out itself. These answers become accounts, and a username found there is
scanned too.

| Source | Sent | What it can show |
|---|---|---|
| Gravatar, Libravatar | a code of the address | profile or picture |
| GitHub accounts | the address | username, name, place |
| ORCID | the address | name, institutions |
| Launchpad | the address | username, name |
| keys.openpgp.org, Mailvelope | the address | that a PGP key exists, the name on it |
| Hex.pm | the address | username, packages |
| Code review sites: Chromium, Android, Go, OpenStack, Wikimedia, LibreOffice, LineageOS, Osmocom | the address | username, name, last change |
| Bug trackers: Mozilla, KDE, Wine, SUSE, LibreOffice, FreeBSD, GCC, Sourceware | the address | name, one bug it filed |
| Internet Archive | the address | screen name, number of uploads |
| Google Calendar | the address | name, time zone and size of a calendar made public, never what it says |
| Keybase | a PGP key's fingerprint, only when a source above gave one | username, name, proven accounts |
| The address itself | the account's name or number | the account behind a GitHub or GitLab noreply, cpan.org or users.sourceforge.net address |

KDE, FreeBSD, GCC and Sourceware can hold reports from older, mail-driven
trackers, so only reports filed after a fixed later date count there.

**Anyone:** any address can be written there, or Helix could not confirm that
it is checked. These are leads. They tie no accounts together, and their
usernames are not scanned.

| Source | Sent | What it can show |
|---|---|---|
| GitHub commits | the address | author name |
| keyserver.ubuntu.com | the address | names and other addresses on the key |
| Kernel mailing lists | the address | sender name |
| CPAN | the address | author id, name, place |
| R packages | the address | maintainer, GitHub name |
| Project mailing lists: Fedora, Python, OpenStack, Wikimedia, CentOS, Ceph, AlmaLinux | the address | sender name, a date |
| Apache mailing lists | the address | sender name, months active |
| Debian bug reports | the address | reporter name, number of reports |
| Scientific papers (Europe PMC) | the address | a paper that prints it, the author |
| Clinical trials | the address | contact name, a study (phone numbers are left out) |
| Hacker News | the address | who posted it most, which need not be its owner |
| IETF | the address | name, biography |
| Bluesky | only the domain | the account that holds the domain, not asked for mail providers |

For any domain that is not a mail provider, Helix also asks dns.google for its
mail servers and rdap.org for the day it was registered. Both see only the domain.

## How an answer is checked

- It counts only when it shows the address itself, or the picture code made
  from it. A search that matches loosely finds nothing.
- One of the 16 sources added in 7.1.0 that knows the address is also asked
  about a made-up one at the same domain (not Bluesky, which is sent only a
  domain). If it knows that too, the answer is dropped.
- A source that does not answer is "not checked", never "nothing".
- Once a day the [site check](SITE_CHECK.md) asks every source in
  `DIRECTORIES` about a published team or test address and about a made-up
  one. A source that says yes to the made-up one is not asked until it passes
  again.

## Tried and left out (December 2026)

| Place | Why |
|---|---|
| Proton key server | gives a key for an address that does not exist |
| Hudson Rock | its answer includes partly masked passwords |
| npm | its search found 2 of 24 addresses npm itself lists, so "nothing" would mislead |
| GitLab by address | does not search by address |
| SEC filings | refuses tools that do not send a contact address |
| RIPE, PeeringDB, NSF | do not search by address, or ignore it |
| Kernel, Red Hat, Gentoo and WebKit bug trackers | hide part of the address |

Never used: sign-up, login or password-reset forms, and the address's own mail
or web server. Their owner could notice.
