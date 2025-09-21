from typing import List, Dict
WEIGHTS = {"blocker": 40, "major": 20, "minor": 5, "nit": 2}
def compute_score(findings: List[Dict]) -> int:
    if not findings: return 100
    penalty = sum(WEIGHTS.get(f.get('severity','minor'),5) for f in findings)
    return max(0, 100 - penalty)
