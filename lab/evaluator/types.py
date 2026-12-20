from dataclasses import dataclass, field

#: Năm giá trị hợp pháp của `Evaluation.outcome` (một chuỗi gõ sai sẽ chảy vào evaluation.json nếu không chặn).
OUTCOMES = ("recovered", "not_recovered", "detected", "not_detected", "inconclusive")


@dataclass
class Evaluation:
    outcome: str  # recovered | not_recovered | detected | not_detected | inconclusive
    verified: bool
    detail: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.outcome not in OUTCOMES:
            raise ValueError(f"outcome must be one of {OUTCOMES}, got {self.outcome!r}")
