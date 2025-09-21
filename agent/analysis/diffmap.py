import re
from typing import Dict
HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(?P<start>\d+)(?:,(?P<count>\d+))? @@")
def map_patch_line_to_newfile_line(patch: str) -> Dict[int, int]:
    mapping = {}
    new_line = 0
    for idx, raw in enumerate(patch.splitlines(), start=1):
        if raw.startswith("@@"):
            m = HUNK_RE.match(raw)
            if m:
                new_line = int(m.group("start"))
            continue
        if raw.startswith('+') and not raw.startswith('+++'):
            mapping[idx] = new_line
            new_line += 1
        elif raw.startswith('-') and not raw.startswith('---'):
            continue
        else:
            new_line += 1
    return mapping
