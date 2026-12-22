"""
Reading other projects' site databases, one entry at a time.

These databases change without notice. In December 2026 Sherlock began to
list several checks for some sites, and one entry in the new form made Helix
drop the whole database. Now an entry that cannot be read costs only itself,
and when nothing can be read or downloaded the last good copy is used.
"""

import json
from pathlib import Path
from typing import Callable, Dict, Iterable, Optional, Tuple


def each_entry(items: Iterable[Tuple[str, object]],
               translate: Callable[[object], Optional[dict]]) -> Tuple[Dict[str, dict], int]:
    """({name: definition}, entries that raised). `translate` returns None for
    an entry it leaves out on purpose; only one that raises is counted."""
    out: Dict[str, dict] = {}
    unreadable = 0
    for name, entry in items:
        try:
            pdef = translate(entry)
        except Exception:                 # whatever a changed format causes
            unreadable += 1
            continue
        if pdef:
            out[name] = pdef
    return out, unreadable


def stale_copy(cache_file: Path) -> Optional[dict]:
    """The saved copy of a database whatever its age, or None."""
    try:
        data = json.loads(Path(cache_file).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and data else None
