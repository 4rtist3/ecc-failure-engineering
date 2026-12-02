from dataclasses import dataclass, field


@dataclass
class Evaluation:
    outcome: str  # recovered | not_recovered | detected | not_detected | inconclusive
    verified: bool
    detail: dict = field(default_factory=dict)
