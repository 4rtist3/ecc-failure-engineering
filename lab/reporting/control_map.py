"""Where every control is enforced — the single source of the table in docs/report/security-architecture.md.

Each citation is (text shown, file, token). `lab/tests/test_control_map.py` (1) checks that every token is
still in its file, (2) checks that the fault profiles disable exactly the control the map says, and
(3) checks that the markdown between the markers equals `render_markdown()`, so the document cannot drift
from the code. Regenerate the section with:  python -m lab.reporting.control_map
"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOC = ROOT / "docs" / "report" / "security-architecture.md"
START, END = "<!-- control-map:start -->", "<!-- control-map:end -->"

AREAS = ("backend", "contracts", "lab", "dapp")
HEADERS = {
    "backend": "Backend (`services/backend/src`)",
    "contracts": "Hợp đồng (`contracts/src`)",
    "lab": "Lab (`lab/`)",
    "dapp": "DApp (`apps/dapp/src`)",
}
NEVER = "— không bao giờ"


def C(text: str, path: str, token: str) -> tuple[str, str, str]:
    """A claim with the file line that proves it."""
    return (text, path, token)


def N(text: str) -> tuple[str, None, None]:
    """A stated non-applicability (no citation to check)."""
    return (text, None, None)


CONTROL_MAP: list[dict] = [
    {
        "id": "SEC-C01",
        "what": "Receiver kiểm tra điểm epk nằm trên P-256 trước khi tính Z = d·epk (invalid-curve / small-subgroup)",
        "profile": "D_missing_validation",
        "backend": [
            C("bên strict: từ chối khi `!isOnP256(epk)` (`decrypt.ts`)", "services/backend/src/envelope/decrypt.ts", "isOnP256(parsed.epk.x, parsed.epk.y)"),
            C("chọn strict/legacy theo profile (`service.ts`)", "services/backend/src/orders/service.ts", "cfg.faults.receiver.validate_point"),
            C("bên lỗi: `decryptEnvelopeLegacy` bỏ qua kiểm tra", "services/backend/src/envelope/decrypt.ts", "decryptEnvelopeLegacy"),
        ],
        "contracts": [N("— (lớp JWE ngoài chuỗi; Router không nhận epk)")],
        "lab": [
            C("target D: `EcdhOracle.query` chỉ nhận điểm hợp lệ khi `validate`", "lab/track_d/oracle.py", 'if self._validate and kind != "valid"'),
            C("`validate` đọc từ profile, không từ lời gọi", "lab/track_d/experiments/run_d.py", "load_profile(profile).receiver.validate_point"),
        ],
        "dapp": [N("—")],
    },
    {
        "id": "SEC-N01",
        "what": "Nonce ký xác định / không thiên lệch (HNP cần nonce thiên lệch)",
        "profile": "E_nonce_bias",
        "backend": [C("backend không ký đơn hàng; chỉ công bố `faults.signer` qua `GET /config`", "services/backend/src/api/routes/config.ts", "faults")],
        "contracts": [N("— (`ECDSA.tryRecover` không phụ thuộc cách chọn nonce)")],
        "lab": [
            C("signer thiên lệch `zero_msb_bits` đọc từ profile", "lab/track_e/hnp.py", "def biased_signatures"),
            C("tấn công: HNP → lattice → `recover_msb`, kiểm d·G == Q", "lab/track_e/hnp.py", "def recover_msb"),
        ],
        "dapp": [C("ví dev ký theo chính sách nonce từ `/config` (`msb_zero` khi lỗi)", "apps/dapp/src/wagmi.ts", "signSerializedTypedData")],
    },
    {
        "id": "SEC-F01",
        "what": "Build constant-time (không nhánh theo bit bí mật)",
        "profile": "F_vulnerable_build",
        "backend": [N("—")],
        "contracts": [N("—")],
        "lab": [
            C("`timing.build` → target probe: vuln = `target_vuln`, fixed = `target_ct`", "lab/track_f/collector.py", "BUILD_TO_TARGET"),
            C("probe C: nhánh theo bit", "lab/track_f/probe/probe.c", "target_vuln"),
            C("dò: CI bootstrap của hiệu số median loại 0 và > 2 tick", "lab/track_f/analysis.py", "abs(diff) > 2 * res"),
        ],
        "dapp": [N("—")],
    },
    {
        "id": "SEC-V01",
        "what": "Chính sách verifier: low-s theo profile cho đơn hàng và JWT; range r,s luôn được thực thi (không tắt được)",
        "profile": "G_weak_policy",
        "backend": [
            C("đơn hàng: `recoverWithPolicy(orderHash, sig, faults.verifier)`", "services/backend/src/orders/validate.ts", "recoverWithPolicy"),
            C("JWT: từ chối high-s khi `canonicalSignature`", "services/backend/src/auth/verify.ts", "policy.canonicalSignature && s > HALF_N"),
        ],
        "contracts": [C("Router luôn strict: OZ `ECDSA.tryRecover` (low-s)", "contracts/src/SwapRouter.sol", "ECDSA.tryRecover")],
        "lab": [C("adapter EVM `enforce_low_s` theo profile; range luôn kiểm", "lab/track_g/adapters/__init__.py", "enforce_low_s")],
        "dapp": [N("—")],
    },
    {
        "id": "SEC-L01",
        "what": "Nonce đơn hàng theo owner + domain EIP-712 ở Router",
        "profile": NEVER,
        "backend": [C("từ chối sớm khi nonce on-chain lệch", "services/backend/src/orders/service.ts", 'functionName: "nonces"')],
        "contracts": [
            C("`nonces[owner]` tiêu trước mọi lời gọi ngoài", "contracts/src/SwapRouter.sol", "nonces[o.owner] = orderNonce + 1"),
            C("domain `ECCLabSwapRouter` / chainId / router", "contracts/src/SwapRouter.sol", "EIP712("),
        ],
        "lab": [N("—")],
        "dapp": [N("—")],
    },
    {
        "id": "SEC-E01",
        "what": "Cô lập ground truth: manifest sha256, phát hiện can thiệp, thư mục truth 0700",
        "profile": NEVER,
        "backend": [N("—")],
        "contracts": [N("—")],
        "lab": [
            C("manifest + sha256 của mọi artifact", "lab/common/manifest.py", "sha256"),
            C("solver sửa input ⇒ `inconclusive`", "lab/common/oracle_runner.py", "tampered"),
            C("truth root 0700 / tệp 0600", "lab/common/run_support.py", "0o700"),
        ],
        "dapp": [N("—")],
    },
    {
        "id": "SEC-S01",
        "what": "Bí mật mount theo service; relayer chỉ có một tệp khoá gas read-only",
        "profile": NEVER,
        "backend": [
            C("khoá gas không được group/world-readable", "services/backend/src/relayer/gasKey.ts", "mode & 0o077"),
            C("compose: relayer mount đúng 1 tệp `relayer.key:ro`; api chỉ `receiver/` + `jwt/`; indexer không có", "deploy/compose/stack.yml", "relayer.key:/secrets/relayer.key:ro"),
        ],
        "contracts": [N("—")],
        "lab": [N("—")],
        "dapp": [N("—")],
    },
]

CROSS_CHECK: list[tuple[str, str, str]] = [
    C("backend: `disabled_controls` khai báo phải khớp giá trị suy ra, nếu không tiến trình không khởi động", "services/backend/src/faults.ts", "controlsOff"),
    C("lab: cùng kiểm tra trong `lab/common/faults.py`", "lab/common/faults.py", "disabled_controls"),
]


def _cell(items: list[tuple[str, str | None, str | None]]) -> str:
    """Các trích dẫn của một ô; `|` trong văn bản được escape để không vỡ bảng Markdown."""
    return "<br>".join(text.replace("|", "\\|") for text, _, _ in items)


def render_markdown() -> str:
    head = "| Control · kiểm soát gì | Profile tắt | " + " | ".join(HEADERS[a] for a in AREAS) + " |"
    sep = "|" + "---|" * (2 + len(AREAS))
    rows = []
    for c in CONTROL_MAP:
        profile = c["profile"]
        cells = [f"**{c['id']}** — {c['what']}", profile if profile == NEVER else f"`{profile}`"]
        cells += [_cell(c[a]) for a in AREAS]
        rows.append("| " + " | ".join(cells) + " |")
    notes = [f"- {text}" for text, _, _ in CROSS_CHECK]
    return "\n".join([head, sep, *rows, "", "**Kiểm chéo profile ↔ giá trị (mỗi profile lỗi tắt đúng một control):**", *notes])


def doc_section() -> str | None:
    """The markdown currently between the markers (None when the section is absent)."""
    text = DOC.read_text(encoding="utf-8")
    if START not in text or END not in text:
        return None
    return text.split(START)[1].split(END)[0].strip("\n")


def sync_doc() -> bool:
    """Rewrite the marked section; returns True when the file changed."""
    text = DOC.read_text(encoding="utf-8")
    if text.count(START) != 1 or text.count(END) != 1:
        raise SystemExit(f"{DOC}: markers {START!r}/{END!r} must appear exactly once")
    head, rest = text.split(START, 1)
    _, tail = rest.split(END, 1)
    new = f"{head}{START}\n{render_markdown()}\n{END}{tail}"
    if new != text:
        DOC.write_text(new, encoding="utf-8")
        return True
    return False


if __name__ == "__main__":
    print("updated" if sync_doc() else "already in sync")
