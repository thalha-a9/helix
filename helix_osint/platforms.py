"""
Helix: Platform Definitions
Detection methods: og_meta | text_not_present | text_present | status_code | api_json
check_url: separate URL for HTTP probe (API endpoint) vs url (display link)
"""

_BIO_PATTERNS_DEVELOPER = {
    "twitter":   r"(?:twitter|x)\.com/([a-zA-Z0-9_]{1,50})",
    "linkedin":  r"linkedin\.com/in/([a-zA-Z0-9_\-]{1,100})",
    "instagram": r"instagram\.com/([a-zA-Z0-9_.]{1,50})",
    "youtube":   r"youtube\.com/(?:@|c/|user/)([a-zA-Z0-9_.\-]{1,100})",
    "medium":    r"medium\.com/@([a-zA-Z0-9_\-]{1,50})",
    "devto":     r"dev\.to/([a-zA-Z0-9_\-]{1,50})",
    "website":   r"(https?://(?!github\.com|linkedin\.com|twitter\.com|x\.com)[a-zA-Z0-9\-]+\.[a-zA-Z]{2,}[^\s\"\'<>]*)",
}

_BIO_PATTERNS_SOCIAL = {
    "github":   r"github\.com/([a-zA-Z0-9_\-]{1,100})",
    "linkedin": r"linkedin\.com/in/([a-zA-Z0-9_\-]{1,100})",
    "youtube":  r"youtube\.com/(?:@|c/|user/)([a-zA-Z0-9_.\-]{1,100})",
    "website":  r"(https?://(?!twitter\.com|x\.com|instagram\.com)[a-zA-Z0-9\-]+\.[a-zA-Z]{2,}[^\s\"\'<>]*)",
}

# "known" is an account that exists on the site. The daily site check looks
# for it to prove the rule still finds a real account. 36 of them were found
# and confirmed by the control probe on 10 Nov 2026; the rest (Instagram,
# Facebook, YouTube, Reddit, Pinterest, Tumblr, HackerNews, npm, Codepen,
# ProductHunt, Replit, Bitbucket, Patreon, Wattpad, Spotify, LinkedIn) could
# not be reached from the address that test ran from and are well-known
# accounts the daily check will confirm or flag.
PLATFORMS = {

    # Social
    "Twitter/X": {
        "known": "google",
        "url":             "https://x.com/{username}",
        "method":          "text_not_present",
        # X's server-rendered not-found page (checked 2026-10); the older
        # "This account doesn't exist" text is drawn by JavaScript.
        "not_found_text":  "User Profile Not Found",
        "tls_impersonate": True,
        "category": "social", "color": "#1DA1F2",
        "bio_patterns": _BIO_PATTERNS_SOCIAL, "bio_extract": True,
    },
    "Instagram": {
        "known": "nasa",
        # Logged out, only a real account's page carries its og:title,
        # "Name (@user) - Instagram photos and videos" (@ is HTML-escaped).
        # Unknown names and login walls have none, the old "not found" text
        # check passed on those.
        "url": "https://www.instagram.com/{username}/",
        "method": "og_meta", "og_found": ["(&#064;{username})", "(@{username})"],
        "tls_impersonate": True, "requires_tls": True,
        "category": "social", "color": "#E1306C",
    },
    "TikTok": {
        "known": "google",
        # A real account's page embeds its user record ("uniqueId"); an
        # unknown name gets statusCode 10221 and no record.
        "url": "https://www.tiktok.com/@{username}",
        "method": "text_present", "found_text": '"uniqueId":"{username}"',
        "tls_impersonate": True,
        "category": "social", "color": "#010101",
    },
    "Facebook": {
        "known": "nasa",
        "url": "https://www.facebook.com/{username}",
        "method": "text_not_present", "not_found_text": "The link you followed may be broken",
        "tls_impersonate": True, "requires_tls": True,
        "category": "social", "color": "#1877F2",
    },
    "LinkedIn": {
        "known": "williamhgates",
        "url": "https://www.linkedin.com/in/{username}",
        "method": "text_not_present", "not_found_text": "Page not found",
        "tls_impersonate": True,
        "category": "social", "color": "#0A66C2",
    },
    "Pinterest": {
        "known": "nasa",
        "url": "https://www.pinterest.com/{username}/",
        "method": "og_meta",
        "og_not_found": ["Page Not Found", "Pinterest – The world"],
        "category": "social", "color": "#E60023",
    },
    "Snapchat": {
        "known": "nasa",
        "url": "https://www.snapchat.com/add/{username}",
        "method": "og_meta", "og_found": ["{username}"],
        "category": "social", "color": "#FFFC00",
    },
    "Tumblr": {
        "known": "nasa",
        "url": "https://www.tumblr.com/{username}",
        "method": "text_not_present", "not_found_text": "There\u2019s nothing here",
        "category": "social", "color": "#35465C",
    },
    "Mastodon": {
        "known": "nasa",
        "url": "https://mastodon.social/@{username}",
        "method": "og_meta", "og_not_found": ["Page not found", "Error 404"],
        "category": "social", "color": "#6364FF",
    },
    "Bluesky": {
        "known": "google",
        # SPA: static HTML never contains "Profile not found". Use AT Protocol API instead.
        "url":       "https://bsky.app/profile/{username}.bsky.social",
        "check_url": "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={username}.bsky.social",
        "method": "status_code", "found": [200],
        "category": "social", "color": "#0085FF",
    },
    "Threads": {
        "known": "google",
        "url": "https://www.threads.com/@{username}",
        "method": "text_not_present", "not_found_text": "isn\u2019t available",
        "tls_impersonate": True,
        "category": "social", "color": "#000000",
    },
    "VK": {
        "known": "google",
        # VK answers 404 for an unregistered short name and 200 (often a bare
        # login wall without the name in it) for a registered one.
        "url": "https://vk.com/{username}",
        "method": "status_code", "found": [200], "name_in_page": False,
        "category": "social", "color": "#4C75A3",
    },
    "Telegram": {
        "known": "google",
        # Telegram og:title for existing = "Telegram: Contact @{username}"
        # For non-existent = "Telegram: Contact @{username}" BUT page body says "If you have Telegram, you can contact": unreliable
        # Better: check for specific text that only appears on valid profiles
        "url": "https://t.me/{username}",
        "method": "text_present", "found_text": "tgme_page_extra",
        "category": "social", "color": "#26A5E4",
    },

    # Developer / Security
    "GitHub": {
        "known": "nasa",
        "url": "https://github.com/{username}",
        "method": "og_meta", "og_not_found": ["Page not found", "Not Found"],
        "category": "dev", "color": "#f0f6fc",
        "bio_extract": True, "bio_patterns": _BIO_PATTERNS_DEVELOPER,
    },
    "GitLab": {
        "known": "john",
        # Groups share the user URL space (gitlab.com/torvalds is a group), so
        # the profile page cannot tell them apart. The users API only returns
        # real user accounts: a group or a missing name returns [].
        "url": "https://gitlab.com/{username}",
        "check_url": "https://gitlab.com/api/v4/users?username={username}",
        "method": "text_present", "found_text": '"username":"{username}"',
        "category": "dev", "color": "#FC6D26",
    },
    "HackerNews": {
        "known": "pg",
        "url": "https://news.ycombinator.com/user?id={username}",
        "method": "text_not_present", "not_found_text": "No such user",
        "category": "dev", "color": "#FF6600",
    },
    "HackerOne": {
        "known": "john",
        "url": "https://hackerone.com/{username}",
        "method": "og_meta", "og_not_found": ["Page Not Found", "404"],
        "category": "dev", "color": "#494649",
    },
    "Bugcrowd": {
        "url": "https://bugcrowd.com/{username}",
        "method": "og_meta", "og_not_found": ["Page not found"],
        "category": "dev", "color": "#F26822",
    },
    "Replit": {
        "known": "amasad",
        # Valid user og:title is "@username - Replit"
        # Invalid/homepage = "Replit" (caught by GENERIC_TITLES in verifier)
        # og_found check is the primary signal, title MUST contain @username
        "url": "https://replit.com/@{username}",
        "method": "og_meta",
        "og_found": ["@{username}"],  # only og_found: no og_not_found clash
        "category": "dev", "color": "#F26207",
    },
    "Codepen": {
        "known": "chriscoyier",
        "url": "https://codepen.io/{username}",
        "method": "og_meta", "og_not_found": ["CodePen", "doesn't exist"],
        "category": "dev", "color": "#AEAEAE",
    },
    "Dev.to": {
        "known": "nasa",
        "url": "https://dev.to/{username}",
        "method": "og_meta", "og_not_found": ["Page not found", "404"],
        "category": "dev", "color": "#0A0A0A",
        "bio_extract": True, "bio_patterns": _BIO_PATTERNS_DEVELOPER,
    },
    "StackOverflow": {
        "known": "john",
        # SO user URLs use numeric IDs, username search is unreliable; skip or use search
        # Use SO's search API as proxy: if username exists in top results, mark found
        "url": "https://stackoverflow.com/users/{username}",
        "method": "text_not_present", "not_found_text": "Page Not Found",
        "category": "dev", "color": "#F58025",
    },
    "npm": {
        "known": "sindresorhus",
        "url": "https://www.npmjs.com/~{username}",
        "method": "og_meta", "og_not_found": ["npm | Not found"],
        "category": "dev", "color": "#CB3837",
    },
    "PyPI": {
        # Only flag if user has actually published packages (text_present on project link).
        # Verifier catches "we looked everywhere" WAF/not-found pages automatically.
        "url":        "https://pypi.org/user/{username}/",
        "method":     "text_present",
        "found_text": "pypi.org/project/",
        "category": "dev", "color": "#3775A9",
    },
    "Bitbucket": {
        "known": "atlassian",
        "url": "https://bitbucket.org/{username}",
        "method": "og_meta", "og_not_found": ["Page not found"],
        "category": "dev", "color": "#0052CC",
    },
    "Sourceforge": {
        "url": "https://sourceforge.net/u/{username}/profile/",
        "method": "text_not_present", "not_found_text": "Page Not Found",
        "category": "dev", "color": "#FF6600",
    },

    # Content / Creative
    "YouTube": {
        "known": "nasa",
        "url": "https://www.youtube.com/@{username}",
        "method": "og_meta", "og_not_found": ["404", "This page isn"],
        "category": "content", "color": "#FF0000",
    },
    "Twitch": {
        "known": "nasa",
        "url": "https://www.twitch.tv/{username}",
        "method": "og_meta", "og_found": ["{username}"],
        "category": "content", "color": "#9146FF",
    },
    "Medium": {
        "known": "nasa",
        # Non-existent users redirect to the homepage, og:title "Medium - Where good ideas find you"
        # Also catches: "Out of nothing, something" (older Medium 404)
        "url": "https://medium.com/@{username}",
        "method": "og_meta",
        "og_not_found": [
            "Where good ideas find you", "Out of nothing, something",
            "Page not found", "404", "Medium – Get smarter",
        ],
        "category": "content", "color": "#000000",
    },
    "Substack": {
        "known": "nasa",
        "url": "https://{username}.substack.com",
        "method": "text_not_present", "not_found_text": "This page does not exist",
        "category": "content", "color": "#FF6719",
    },
    "Patreon": {
        "known": "kurzgesagt",
        "url": "https://www.patreon.com/{username}",
        # A removed account still answers 200, titled "Removed | Patreon"
        # (seen for patreon.com/jack, Oct 2026): it has no live profile.
        "method": "og_meta",
        "og_not_found": ["Page not found", "Not found | Patreon", "Removed | Patreon"],
        "tls_impersonate": True,
        "category": "content", "color": "#FF424D",
    },
    "Behance": {
        "known": "nasa",
        "url": "https://www.behance.net/{username}",
        "method": "og_meta", "og_not_found": ["Page Not Found"],
        "category": "content", "color": "#1769FF",
    },
    "Dribbble": {
        "known": "google",
        "url": "https://dribbble.com/{username}",
        "method": "og_meta", "og_not_found": ["Dribbble - Page Not Found"],
        "category": "content", "color": "#EA4C89",
    },
    "Flickr": {
        "known": "nasa",
        "url": "https://www.flickr.com/people/{username}",
        "method": "text_not_present", "not_found_text": "Page not found",
        "category": "content", "color": "#0063DC",
    },
    "Vimeo": {
        "known": "google",
        "url": "https://vimeo.com/{username}",
        "method": "og_meta", "og_not_found": ["Vimeo", "Page Not Found"],
        "category": "content", "color": "#1AB7EA",
    },
    "SoundCloud": {
        "known": "nasa",
        "url": "https://soundcloud.com/{username}",
        "method": "og_meta", "og_not_found": ["SoundCloud - 404"],
        "category": "content", "color": "#FF5500",
    },
    "Spotify": {
        "known": "spotify",
        # Spotify og:title for existing = "{username}'s profile" or display name
        # For non-existent: redirects to homepage or returns generic title
        "url": "https://open.spotify.com/user/{username}",
        "method": "og_meta", "og_not_found": ["Spotify – Web Player", "Page not found"],
        "category": "content", "color": "#1DB954",
    },
    "Bandcamp": {
        "known": "nasa",
        "url": "https://bandcamp.com/{username}",
        "method": "text_not_present", "not_found_text": "Sorry, that something isn",
        "category": "content", "color": "#1DA0C3",
    },
    "Wattpad": {
        "known": "wattpad",
        "url": "https://www.wattpad.com/user/{username}",
        "method": "og_meta", "og_not_found": ["Wattpad | 404"],
        "category": "content", "color": "#FF5A00",
    },

    # Gaming
    "Steam": {
        "known": "nasa",
        # Positive evidence only: rate-limit and error pages lack the not-found
        # text too, which made a missing marker read as "found".
        "url": "https://steamcommunity.com/id/{username}",
        "method": "text_present", "found_text": "g_rgProfileData",
        "category": "gaming", "color": "#1B2838",
    },
    "Chess.com": {
        "known": "google",
        # Use Chess.com's public API: returns 404 for non-existent users. Zero false positives.
        "url":       "https://www.chess.com/member/{username}",
        "check_url": "https://api.chess.com/pub/player/{username}",
        "method": "status_code", "found": [200],
        "category": "gaming", "color": "#81B64C",
    },
    "Lichess": {
        "known": "nasa",
        # Lichess API returns 404 for non-existent users
        "url":       "https://lichess.org/@/{username}",
        "check_url": "https://lichess.org/api/user/{username}",
        "method": "status_code", "found": [200],
        "category": "gaming", "color": "#FFFFFF",
    },
    "Roblox": {
        "known": "torvalds",
        "url": "https://www.roblox.com/user.aspx?username={username}",
        "method": "text_not_present", "not_found_text": "Page cannot be found",
        "category": "gaming", "color": "#00A2FF",
    },
    "Itch.io": {
        "known": "nasa",
        "url": "https://{username}.itch.io",
        "method": "text_not_present", "not_found_text": "is not a valid",
        "category": "gaming", "color": "#FA5C5C",
    },

    # Forums / Community
    "Reddit": {
        "known": "nasa",
        # JSON API: valid user returns {"kind":"t2","data":{"name":"...","is_employee":...}}
        # Invalid user returns HTTP 404. Text-present on "is_employee" is 100% reliable.
        "url":       "https://www.reddit.com/user/{username}",
        "check_url": "https://www.reddit.com/user/{username}/about.json",
        "method":    "text_present",
        "found_text": '"is_employee"',   # only present in valid user JSON
        "category": "forum", "color": "#FF4500",
        "bio_extract": True, "bio_patterns": _BIO_PATTERNS_SOCIAL,
    },
    "Quora": {
        "url": "https://www.quora.com/profile/{username}",
        "method": "og_meta", "og_not_found": ["Page Not Found", "Quora"],
        "category": "forum", "color": "#B92B27",
    },
    "ProductHunt": {
        "known": "rrhoover",
        "url": "https://www.producthunt.com/@{username}",
        "method": "og_meta", "og_not_found": ["Page not found"],
        "category": "forum", "color": "#DA552F",
    },
    "Lobsters": {
        "known": "google",
        "url": "https://lobste.rs/~{username}",
        "method": "text_not_present", "not_found_text": "Unknown user",
        "category": "forum", "color": "#AC130D",
    },

    # Professional / Other
    "Keybase": {
        "known": "microsoft",
        "url": "https://keybase.io/{username}",
        # Profile pages no longer carry og:title, so use the public API. It
        # answers {"them":[null]} for unknown names and includes the user's
        # verified proofs (Twitter, GitHub, Reddit, domains).
        "check_url": "https://keybase.io/_/api/1.0/user/lookup.json?usernames={username}&fields=basics,proofs_summary",
        "method": "text_present", "found_text": '"username":"{username}"',
        "category": "other", "color": "#33A0FF",
        "bio_extract": True, "bio_patterns": {
            # Keybase proofs: accounts the user cryptographically proved they own
            "twitter":    r'"proof_type":"twitter","nametag":"([A-Za-z0-9_]{1,50})"',
            "github":     r'"proof_type":"github","nametag":"([A-Za-z0-9-]{1,39})"',
            "reddit":     r'"proof_type":"reddit","nametag":"([A-Za-z0-9_-]{1,40})"',
            "hackernews": r'"proof_type":"hackernews","nametag":"([A-Za-z0-9_-]{1,40})"',
            "website":    r'"proof_type":"(?:dns|generic_web_site)","nametag":"([A-Za-z0-9.-]{3,100})"',
        },
    },
    "About.me": {
        "known": "google",
        "url": "https://about.me/{username}",
        "method": "og_meta", "og_not_found": ["about.me | 404"],
        "category": "other", "color": "#00ACED",
    },
    "Gravatar": {
        "known": "google",
        "url": "https://en.gravatar.com/{username}",
        "method": "text_not_present", "not_found_text": "Ooops",
        "category": "other", "color": "#1E8CBE",
    },
    "Linktree": {
        "known": "google",
        "url": "https://linktr.ee/{username}",
        "method": "og_meta", "og_not_found": ["Linktree. The Only Link You", "Page Not Found"],
        "category": "other", "color": "#43E55E",
        "bio_extract": True, "bio_patterns": _BIO_PATTERNS_SOCIAL,
    },
    "Ko-fi": {
        "known": "microsoft",
        # og:title for real user: "Support {name} on Ko-fi!"
        # og:title for non-existent: generic "Ko-fi" (caught by verifier GENERIC_TITLES)
        # Use text_present on profile URL which only appears on real profile pages
        "url": "https://ko-fi.com/{username}",
        "method": "text_present", "found_text": "ko-fi.com/{username}",
        "category": "other", "color": "#FF5E5B",
    },
    "Buy Me a Coffee": {
        "known": "nasa",
        "url": "https://www.buymeacoffee.com/{username}",
        "method": "og_meta", "og_not_found": ["Page not found", "404"],
        "category": "other", "color": "#FFDD00",
    },
    "Carrd": {
        "known": "nasa",
        "url": "https://{username}.carrd.co",
        "method": "text_not_present", "not_found_text": "doesn't exist",
        "category": "other", "color": "#2AADD6",
    },
    "Peerlist": {
        "known": "david",
        "url": "https://peerlist.io/{username}",
        "method": "og_meta", "og_not_found": ["404", "Not Found"],
        "category": "other", "color": "#00AA45",
    },
}

CATEGORY_META = {
    "social":   {"label": "Social Media",   "node_color": "#e879f9"},
    "dev":      {"label": "Dev / Security", "node_color": "#34d399"},
    "content":  {"label": "Content",        "node_color": "#fb923c"},
    "gaming":   {"label": "Gaming",         "node_color": "#60a5fa"},
    "forum":    {"label": "Forums",         "node_color": "#fbbf24"},
    "other":    {"label": "Other",          "node_color": "#94a3b8"},
    "sherlock": {"label": "Sherlock",       "node_color": "#a78bfa"},
}
