"""Architecture and transaction-flow diagrams for the Option-2 write-up (docs/report/security-architecture.md).

Pure matplotlib: DejaVu Sans ships with it, so Vietnamese renders identically on every host
(no system fonts needed). Two figures, each written as PNG (for Word/PDF) and SVG (editable):

  architecture-zones  — deployment view: 5 trust zones, security-critical components (red, SEC-xx tag),
                        secrets, profile config and the numbered transaction path.
  transaction-flow    — sequence view of one swap order with the control applied at each step.

Run:  python -m lab.reporting.architecture      (or call write_architecture_figures() from the report build)
"""
from __future__ import annotations

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402  (backend must be set before pyplot is imported)
from matplotlib.patches import Circle, FancyArrowPatch, FancyBboxPatch, Rectangle  # noqa: E402
from pathlib import Path  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
FIG_DIR = ROOT / "docs" / "report" / "figures"

# Trust zones (docs/threat-model/threat-model.md) -> (fill, border)
Z1, EDGE, Z2, Z3, Z5, Z4 = "Z1", "EDGE", "Z2", "Z3", "Z5", "Z4"
PALETTE = {
    Z1: ("#EAF2FB", "#2E6DA4"),
    EDGE: ("#FDEBD9", "#B9770E"),
    Z2: ("#E8F8F0", "#1E8449"),
    Z3: ("#F4ECF7", "#7D3C98"),
    Z5: ("#ECEFF1", "#5D6D7E"),
    Z4: ("#FEF9E7", "#9A7D0A"),
}
CRIT = "#C0392B"  # security-critical component
FLOW = "#1B2631"  # transaction path
RESP = "#148F77"  # API response
CONF = "#C0392B"  # profile / configuration
RPC = "#5D6D7E"  # direct chain / simulation
# The five trust zones of the Revised architecture (Proposal 2.1/7.8); EDGE is the published boundary between Z1 and Z2.
ZONE_LABELS = {
    Z1: "Z1 · NGƯỜI DÙNG",
    Z2: "Z2 · BACKEND — tin cậy một phần",
    Z3: "Z3 · CHUỖI — anvil 31337 (trong compose)",
    Z4: "Z4 · LAB & CẤU HÌNH TRIỂN KHAI",
    Z5: "Z5 · LƯU TRỮ",
}
plt.rcParams["font.family"] = "DejaVu Sans"
plt.rcParams["svg.fonttype"] = "none"  # keep text as text in the SVG (editable)


# ----------------------------------------------------------------------------- helpers
def _canvas(width: int, height: int):
    """1 data unit == 9 pt, so font sizes translate to box sizes predictably."""
    fig = plt.figure(figsize=(width / 8, height / 8))
    ax = fig.add_axes((0, 0, 1, 1))
    ax.set_xlim(0, width)
    ax.set_ylim(0, height)
    ax.set_aspect("equal")
    ax.axis("off")
    return fig, ax


def zone(ax, x, y, w, h, label, key, note: str | None = None):
    fill, edge = PALETTE[key]
    ax.add_patch(
        FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=1.2", fc=fill, ec=edge, lw=1.4, ls=(0, (4, 2)), zorder=1)
    )
    ax.text(x + 1.2, y + h - 0.8, label, fontsize=9.5, fontweight="bold", color=edge, va="top", ha="left", zorder=5)
    if note:
        ax.text(x + 1.2, y + h - 3.3, note, fontsize=7.2, color="#444", va="top", ha="left", style="italic", zorder=5)


def anchor_text(text, card) -> None:
    """Gắn một text vào đúng thẻ sinh ra nó, để `check_overflow` kiểm thẻ ấy thay vì đoán theo vị trí."""
    text._card = card


def component(ax, x, y, w, h, title, lines, key, tags=(), title_fs=8.8, line_fs=7.8):
    """White card inside a zone. `tags` marks a security-critical component (red border + SEC-xx badge)."""
    _, edge = PALETTE[key]
    crit = bool(tags)
    card = FancyBboxPatch(
        (x, y), w, h, boxstyle="round,pad=0,rounding_size=0.8", fc="white", ec=CRIT if crit else edge, lw=2.0 if crit else 1.1, zorder=3
    )
    ax.add_patch(card)
    anchor_text(
        ax.text(x + 1.0, y + h - 0.7, title, fontsize=title_fs, fontweight="bold", color="#111", va="top", ha="left", zorder=5),
        card,
    )
    if lines:
        anchor_text(
            ax.text(
                x + 1.0,
                y + h - 0.7 - title_fs * 0.16,
                "\n".join(lines),
                fontsize=line_fs,
                color="#222",
                va="top",
                ha="left",
                linespacing=1.3,
                zorder=5,
            ),
            card,
        )
    for i, tag in enumerate(tags):
        tw = 0.56 * len(tag) + 1.6
        tx = x + w - 0.7 - tw - i * (tw + 0.5)
        ax.add_patch(FancyBboxPatch((tx, y + h - 2.5), tw, 1.9, boxstyle="round,pad=0,rounding_size=0.6", fc=CRIT, ec=CRIT, zorder=6))
        anchor_text(
            ax.text(tx + tw / 2, y + h - 1.55, tag, fontsize=7, color="white", fontweight="bold", ha="center", va="center", zorder=7),
            card,
        )


def arrow(ax, p1, p2, *, color=FLOW, ls="-", lw=1.5, number=None, label=None, label_xy=None, label_fs=7.6, rad=0.0, ha="center", va="center", white=True):
    ax.add_patch(
        FancyArrowPatch(p1, p2, arrowstyle="-|>", mutation_scale=12, color=color, lw=lw, ls=ls, connectionstyle=f"arc3,rad={rad}", shrinkA=0, shrinkB=0, zorder=8)
    )
    mid = ((p1[0] + p2[0]) / 2, (p1[1] + p2[1]) / 2)
    if number is not None:
        ax.add_patch(Circle(mid, 1.35, fc=color, ec="white", lw=1.2, zorder=10))
        ax.text(mid[0], mid[1], str(number), fontsize=7.2, color="white", fontweight="bold", ha="center", va="center", zorder=11)
    if label:
        lx, ly = label_xy or (mid[0], mid[1] + 1.9)
        bbox = dict(boxstyle="round,pad=0.22", fc="white", ec="none", alpha=0.95) if white else None
        ax.text(lx, ly, label, fontsize=label_fs, color=color, ha=ha, va=va, zorder=11, linespacing=1.25, bbox=bbox)


def poly_arrow(ax, pts, *, color=CONF, ls="--", lw=1.4):
    """Dashed polyline whose last (arrow) segment is solid so the head is never hidden by a dash gap."""
    xs, ys = zip(*pts[:-1])
    ax.plot(xs, ys, color=color, lw=lw, ls=ls, zorder=8, solid_capstyle="round")
    ax.add_patch(FancyArrowPatch(pts[-2], pts[-1], arrowstyle="-|>", mutation_scale=12, color=color, lw=lw, shrinkA=0, shrinkB=0, zorder=8))


def _holds(card, x: float, y: float) -> bool:
    """Điểm (x, y) có nằm trong thẻ không (theo toạ độ dữ liệu)."""
    return card.get_x() <= x <= card.get_x() + card.get_width() and card.get_y() <= y <= card.get_y() + card.get_height()


def check_overflow(fig, ax, pad_units: float = 0.4) -> list[str]:
    """Mọi text phải nằm trọn trong thẻ trắng (zorder 3) của nó. Trả về danh sách vấn đề.

    Text sinh cùng một thẻ được gắn vào thẻ ấy (`anchor_text`), nên được kiểm đúng thẻ đó kể cả khi anchor
    đã trượt ra ngoài mọi thẻ — nhãn trượt hẳn khỏi thẻ không còn lọt khỏi guard này. Text không thuộc thẻ
    nào (tiêu đề hình, nhãn vùng, nhãn mũi tên, chú giải) chỉ bị kiểm khi anchor của nó nằm trong một thẻ.
    """
    fig.canvas.draw()
    renderer = fig.canvas.get_renderer()
    inv = ax.transData.inverted()
    problems: list[str] = []
    cards = [p for p in ax.patches if isinstance(p, FancyBboxPatch) and p.get_zorder() == 3]
    for t in ax.texts:
        ax_pt, ay_pt = t.get_position()
        card = getattr(t, "_card", None)
        if card is None:
            card = next((c for c in cards if _holds(c, ax_pt, ay_pt)), None)
            if card is None:
                continue
        elif not _holds(card, ax_pt, ay_pt):
            problems.append(
                f"text escaped its card: {t.get_text()[:60]!r} anchor=({ax_pt:.1f},{ay_pt:.1f}) "
                f"card=[{card.get_x():.1f},{card.get_x() + card.get_width():.1f}]"
            )
            continue
        cx, cy = card.get_x(), card.get_y()
        ext = t.get_window_extent(renderer)
        (x0, y0), (x1, y1) = inv.transform([(ext.x0, ext.y0), (ext.x1, ext.y1)])
        if x1 > cx + card.get_width() - pad_units or x0 < cx + pad_units or y0 < cy + 0.2:
            problems.append(f"text overflows card: {t.get_text()[:60]!r} text=[{x0:.1f},{x1:.1f}] card=[{cx:.1f},{cx + card.get_width():.1f}]")
    return problems


# ----------------------------------------------------------------------------- figure 1: zones
def draw_architecture(out_dir: Path = FIG_DIR) -> list[Path]:
    fig, ax = _canvas(160, 126)
    ax.text(80, 124.2, "Kiến trúc triển khai — 5 vùng tin cậy Z1–Z5, mỗi profile một stack riêng", fontsize=15, fontweight="bold", ha="center", va="center")
    ax.text(
        80,
        120.4,
        "6 profile (standard · fixed · D_missing_validation · E_nonce_bias · F_vulnerable_build · G_weak_policy): 1 compose project ecclab-<p> · 1 schema DB · 1 thư mục secret —"
        " mỗi profile lỗi tắt đúng 1 control, đổi tuần tự bằng make lab-switch (REQ-09), DApp không có nút bật/tắt",
        fontsize=8.6,
        color="#444",
        ha="center",
        va="center",
    )

    # Z1 — user
    zone(ax, 2, 70, 28, 42, ZONE_LABELS[Z1], Z1)
    component(
        ax, 4, 89, 24, 18.5, "DApp — React + wagmi",
        [
            "• không giữ private key",
            "• không có nút bật/tắt lỗi",
            "• GET /config: chainId, router, pool, faults",
            "• /receiver-key · /quote · JWE ECDH-ES",
            "• đăng nhập ví → JWT ES256 (/auth/*)",
            "• POST /orders (epk tạm thời, P-256)",
            "• GET /orders/:orderHash → trạng thái",
            "• lịch sử lệnh: Bearer JWT",
        ],
        Z1,
    )
    component(
        ax, 4, 71.5, 24, 14.5, "Ví EOA (secp256k1)",
        [
            "• ký EIP-712 SwapOrder (8 trường + domain)",
            "• approve ERC20 là giao dịch riêng",
            "• nonce deterministic RFC 6979",
            "• injected (thật) / mock lab (dev)",
            "• private key không rời ví",
        ],
        Z1,
        tags=["SEC-N01"],
    )

    # Edge
    zone(ax, 42, 70, 20, 42, "BIÊN · EDGE", EDGE)
    component(
        ax, 43.5, 71.5, 17, 36, "nginx 1.27 · :8443",
        [
            "• TLS 1.2/1.3 (chứng chỉ lab)",
            "• CSP default-src 'self'",
            "• nosniff, Referrer-Policy",
            "• client_max_body_size 64k",
            "• cổng publish duy nhất",
            "  (DB, chain, lab không publish)",
            "• phục vụ DApp dist tĩnh",
            "• chuyển /api/* → api (nội bộ)",
            "• :8080 của api không publish",
            "• mạng: edge + front",
        ],
        EDGE,
    )

    # Z2 — backend
    zone(ax, 68, 70, 52, 42, ZONE_LABELS[Z2], Z2, note="đọc plaintext order, trả phí gas; không có quyền rút token; Router không tin backend")
    component(
        ax, 70, 93.5, 48, 13, "api (Fastify) · /orders · /config · /quote · /receiver-key · /auth/*",
        [
            "SEC-C01  Receiver ECDH: giải mã JWE, kiểm tra epk ∈ P-256 trước khi nhân khoá",
            "SEC-V01  Verifier lệnh + JWT ES256: low-s, range r,s, ghim alg/kid/iss/aud/exp",
            "header JWE allowlist · pin alg/enc/typ · từ chối khoá trùng (I8) · vòng đời khoá theo kid",
            "body ≤ 16 KB (413) · rate limit 30 req/10 s (429) · CORS chỉ origin loopback · /rpc lọc method",
            "idempotent theo orderHash · lỗi công khai chỉ code/message/requestId (API13) · mạng: front/app/rpc",
        ],
        Z2,
        tags=["SEC-V01", "SEC-C01"],
    )
    component(
        ax, 70, 82, 48, 10, "relayer · khoá gas #2 (một khoá, một mục đích) · app + rpc",
        [
            "lock singleton (OPS10) · lease khi claim · kiểm tra genesis (API12) · đọc relayer.key từ mount :ro",
            "simulate trước broadcast → revert = rejected, không gửi tx · reconcile không replay tx của genesis cũ",
        ],
        Z2,
        tags=["SEC-S01"],
    )
    component(
        ax, 70, 71.5, 48, 9, "indexer · đọc log Swap · mạng: app + rpc",
        [
            "checkpoint + dedupe (OPS08): quét lại không tạo bản ghi trùng",
            "phát hiện chain reset (OPS09) · không replay tx cũ (I2)",
            "không được mount thư mục secret (không có khoá gas)",
        ],
        Z2,
    )

    # Z3 — chain
    zone(ax, 128, 70, 30, 42, ZONE_LABELS[Z3], Z3)
    component(
        ax, 130, 90, 26, 17.5, "SwapRouter (OZ ECDSA)",
        [
            "• tự xác minh signer, domain (chainId,",
            "  verifyingContract, name, version)",
            "• nonce theo owner, deadline, pair,",
            "  amountIn > 0, minAmountOut",
            "• low-s (SC12) · revert nguyên tử",
            "• tiêu nonce → chặn replay (SC02, SEC-L01)",
            "• KHÔNG tin backend · mạng: rpc",
        ],
        Z3,
        tags=["SEC-L01"],
    )
    component(ax, 130, 84.5, 26, 4.5, "Pool constant-product x·y = k", ["invariant SC21: k không giảm, reserves = balance"], Z3)
    component(
        ax, 130, 71.5, 26, 11.5, "LBA / LBB (ERC20 lab) + Faucet",
        [
            "• approve là giao dịch riêng của ví (Z1)",
            "• token lab, không có giá trị thật",
            "• chain (anvil) + deployer one-shot",
            "  chạy trong compose, chỉ mạng rpc",
        ],
        Z3,
    )

    # Z4 — lab & deployment config
    zone(ax, 2, 22, 60, 38, ZONE_LABELS[Z4], Z4, note="tiến trình Python riêng, chỉ operator bật target lỗi; target lỗi không phải tham số API")
    component(
        ax, 4, 39.5, 56, 15.5, "deploy/profiles/<p>.yaml — nguồn sự thật duy nhất cho 6 profile",
        [
            "mỗi profile = compose project ecclab-<p> riêng · make lab-switch PROFILE=<p> (đổi tuần tự)",
            "standard / fixed: disabled_controls = [] · mỗi profile lỗi chỉ tắt đúng 1 control",
            "D_missing_validation: SEC-C01 · E_nonce_bias: SEC-N01 · F_vulnerable_build: SEC-F01 · G_weak_policy: SEC-V01",
            "disabled_controls phải khớp tham số — kiểm chéo lúc khởi động (faults.ts); tên profile lạ bị từ chối",
            "SWAP_PROFILE cố định theo service trong compose; không header/query nào đổi được; DApp chỉ xem qua /config.faults",
        ],
        Z4,
        tags=["6 profile"],
    )
    component(
        ax, 4, 30.5, 56, 8, "run_track / cycle · solver D · E · F · G · probe C · CVE adapter",
        [
            "D oracle invalid-curve (cục bộ) → SEC-C01 · E HNP/lattice nonce lệch → SEC-N01 · F timing nhân vô hướng → SEC-F01",
            "G differential 4 thư viện → SEC-V01 · evaluator độc lập: solver không đọc truth root (REQ-15/16/17) · manifest có hash",
        ],
        Z4,
    )
    component(
        ax, 4, 23.5, 56, 5.5, "compose: 1 project / profile · 5 mạng edge / front / app / rpc / lab (app, rpc internal)",
        ["chỉ :8443 (edge) được publish — DB, chain, lab không publish · CI chạy make test"],
        Z4,
    )

    # Z5 — storage
    zone(ax, 68, 22, 52, 38, ZONE_LABELS[Z5], Z5)
    component(
        ax, 70, 42.5, 48, 12.5, "PostgreSQL · không publish cổng · mạng: app",
        [
            "1 schema / profile (search_path = <profile>, 6 schema) · bảng order, job, key_metadata",
            "vòng đời khoá receiver: active → retiring (cửa sổ overlap) → retired",
            "trạng thái order: received → validated → submitted → confirmed | rejected",
            "advisory lock cho relayer (OPS10) · checkpoint cho indexer (OPS08)",
        ],
        Z5,
    )
    component(
        ax, 70, 31.5, 48, 8.5, "runtime/secrets/<profile>/ — git-ignored, quyền 0600 (SEC-S01)",
        [
            "relayer.key → chỉ relayer mount, :ro · api mount receiver/ và jwt/ (rw) · indexer không có secret",
            "receiver/<kid>.jwk (P-256) · jwt/ khoá ký ES256 · /receiver-key chỉ trả JWK công khai (API15)",
            "tạo bởi scripts/ops/seed-secrets.sh · không bao giờ nằm trong image hoặc git",
        ],
        Z5,
        tags=["bí mật"],
    )
    component(
        ax, 70, 23.5, 48, 8, "bằng chứng lab",
        [
            "corpus D1–D8 (data/public-corpus) · runs/ (evidence, manifest hash)",
            "truth root chỉ evaluator đọc (REQ-15/16/17) · log JSON lọc secret · image digest trong manifest",
        ],
        Z5,
    )

    # ---- transaction path
    arrow(ax, (16, 86), (16, 89), number=1, label="ký EIP-712 SwapOrder", label_xy=(17.8, 87.5), ha="left")
    arrow(ax, (30, 100), (44, 100), number=2, label="HTTPS POST /orders (JWE)", label_xy=(37, 102.2))
    arrow(ax, (60, 100), (68, 100), number=3, label="/api/*", label_xy=(64, 102.2))
    arrow(ax, (70, 96.5), (60, 96.5), color=RESP, ls="--")
    arrow(ax, (44, 96.5), (30, 96.5), color=RESP, ls="--", label="202 {orderHash, status}\nGET /config · /quote", label_xy=(37, 96.5), label_fs=7.2)
    # backend <-> Postgres (zone level; api, relayer and indexer all use the schema of their profile)
    arrow(ax, (72, 70), (72, 60), number=4, label="order + job (idempotent)", label_xy=(73.6, 65), ha="left", label_fs=7.2)
    arrow(ax, (87, 60), (87, 70), number=5, label="claim job (lease, lock)", label_xy=(88.6, 65), ha="left", label_fs=7.2)
    arrow(ax, (102, 70), (102, 60), number=8, label="checkpoint, confirmed", label_xy=(103.6, 65), ha="left", label_fs=7.2)
    # relayer -> Router -> indexer
    arrow(ax, (118, 87), (130, 94), number=6, label="simulate → ký & gửi\nexecuteSwap (khoá gas #2)", label_xy=(124, 97.6), label_fs=7.2)
    arrow(ax, (130, 91.5), (118, 76.5), number=7, label="log Swap (events)", label_xy=(124.5, 82.6), label_fs=7.2)
    # profile -> backend (operator deploy-time only)
    poly_arrow(ax, [(60, 47.5), (65, 47.5), (65, 100.5), (68, 100.5)])
    ax.text(
        63.6, 74, "SWAP_PROFILE · disabled_controls (kiểm chéo lúc khởi động)", fontsize=7.4, color=CONF, rotation=90, ha="center", va="center", zorder=11,
        bbox=dict(boxstyle="round,pad=0.2", fc="white", ec="none", alpha=0.95),
    )
    # wallet/DApp read the chain and broadcast their own signed transactions through the api's RPC gateway
    arrow(
        ax, (24, 112), (150, 112), color=RPC, ls="--", rad=-0.06,
        label="Ví / DApp đọc chain, gửi giao dịch đã ký qua /api/rpc (cổng RPC của api, chỉ các method cho phép) — approve ERC20 riêng; private key không rời ví",
        label_xy=(80, 117.4), label_fs=7.6,
    )

    # ---- legend
    ax.text(2, 20.4, "Chú giải", fontsize=9, fontweight="bold", va="center")
    for i, (key, name) in enumerate([(Z1, "Z1 Người dùng"), (EDGE, "Biên (edge)"), (Z2, "Z2 Backend"), (Z3, "Z3 Chuỗi"), (Z5, "Z5 Lưu trữ"), (Z4, "Z4 Lab & cấu hình")]):
        x = 2 + i * 19
        fill, edge = PALETTE[key]
        ax.add_patch(Rectangle((x, 16.6), 3, 1.8, fc=fill, ec=edge, lw=1.2))
        ax.text(x + 3.8, 17.5, name, fontsize=7.8, va="center")
    ax.add_patch(FancyBboxPatch((2, 11.9), 5, 1.9, boxstyle="round,pad=0,rounding_size=0.4", fc="white", ec=CRIT, lw=2))
    ax.text(7.8, 12.85, "thành phần quan trọng về bảo mật (control SEC-xx gắn ở góc)", fontsize=7.8, va="center")
    arrow(ax, (60, 12.85), (68, 12.85), lw=1.5)
    ax.text(69, 12.85, "luồng giao dịch ①–⑧", fontsize=7.8, va="center")
    arrow(ax, (90, 12.85), (98, 12.85), color=RESP, ls="--")
    ax.text(99, 12.85, "phản hồi API", fontsize=7.8, va="center")
    arrow(ax, (114, 12.85), (122, 12.85), color=CONF, ls="--")
    ax.text(123, 12.85, "cấu hình profile (lúc deploy)", fontsize=7.8, va="center")
    arrow(ax, (148, 12.85), (156, 12.85), color=RPC, ls="--")
    ax.text(146, 12.85, "RPC qua api", fontsize=7.8, va="center", ha="right")
    ax.text(
        2, 7.6,
        "① ví ký EIP-712 → ② DApp mã hoá JWE, POST /orders → ③ edge chuyển /api/* → ④ api ghi order + job → ⑤ relayer claim job (lock, lease)",
        fontsize=7.8, va="center", color="#222",
    )
    ax.text(
        2, 4.4,
        "→ ⑥ simulate rồi ký & gửi executeSwap → Router tự xác minh lại mọi điều kiện, tiêu nonce → ⑦ event Swap → ⑧ indexer ghi confirmed",
        fontsize=7.8, va="center", color="#222",
    )

    return _save(fig, ax, out_dir, "architecture-zones")


# ----------------------------------------------------------------------------- figure 2: sequence
def draw_transaction_flow(out_dir: Path = FIG_DIR) -> list[Path]:
    W, H = 166, 106
    fig, ax = _canvas(W, H)
    ax.text(W / 2, 104.6, "Luồng một lệnh swap — control bảo mật áp dụng ở từng bước", fontsize=14, fontweight="bold", ha="center", va="center")

    actors = [
        (12, "Ví + DApp", Z1, "Z1 · người dùng"),
        (36, "nginx :8443", EDGE, "biên · TLS, CSP, body ≤ 64 KB"),
        (60, "api", Z2, "Z2 · receiver, verifier, JWT"),
        (86, "PostgreSQL", Z5, "Z5 · 1 schema / profile"),
        (112, "relayer", Z2, "Z2 · khoá gas #2"),
        (134, "indexer", Z2, "Z2 · đọc log"),
        (154, "SwapRouter", Z3, "Z3 · anvil 31337"),
    ]
    for x, name, key, sub in actors:
        zone_fill, zone_edge = PALETTE[key]
        box = FancyBboxPatch((x - 10, 95.5), 20, 6.4, boxstyle="round,pad=0,rounding_size=0.8", fc="white", ec=zone_edge, lw=1.8, zorder=3)
        ax.add_patch(box)
        anchor_text(ax.text(x, 100.2, name, fontsize=8.6, fontweight="bold", color=zone_edge, ha="center", va="center", zorder=5), box)
        anchor_text(ax.text(x, 97.4, sub, fontsize=6.8, color="#444", ha="center", va="center", zorder=5), box)
        ax.plot([x, x], [95.5, 7.5], color="#9AA5B1", lw=1, ls=(0, (3, 3)), zorder=2)

    def self_arrow(x, y, number, label):
        poly_arrow(ax, [(x, y + 1.1), (x + 7, y + 1.1), (x + 7, y - 1.1), (x + 0.6, y - 1.1)], color=FLOW, ls="-", lw=1.5)
        ax.add_patch(Circle((x + 3.5, y + 1.1), 1.35, fc=FLOW, ec="white", lw=1.2, zorder=10))
        ax.text(x + 3.5, y + 1.1, str(number), fontsize=7.2, color="white", fontweight="bold", ha="center", va="center", zorder=11)
        ax.text(x + 8.2, y, label, fontsize=7.6, color=FLOW, ha="left", va="center", zorder=11, linespacing=1.25,
                bbox=dict(boxstyle="round,pad=0.22", fc="white", ec="none", alpha=0.95))

    # 1 — read deployment facts (public key + profile faults, read-only)
    arrow(ax, (12, 89), (60, 89), number=1, label="GET /config (chainId, router, pool, token, faults — chỉ đọc) · GET /receiver-key (JWK công khai receiver)")
    # 2 — wallet signs (SEC-N01 lives here)
    self_arrow(12, 82, 2, "ví ký EIP-712 SwapOrder (8 trường + domain) — nonce RFC 6979 (SEC-N01)")
    # 3 — submit
    arrow(ax, (12, 75), (60, 75), number=3, label="POST /orders — JWE Compact ECDH-ES + A256GCM (P-256) · body ≤ 16 KB · rate limit 30 req/10 s")
    # 4/5 — receiver + verifier
    self_arrow(60, 68, 4, "SEC-C01 receiver: kiểm tra epk nằm trên P-256 trước khi tính Z = d·epk — sai → 400 ENVELOPE_REJECTED")
    self_arrow(60, 61, 5, "SEC-V01 verifier: low-s + range r,s → khôi phục signer == owner — sai → 400 INVALID_REQUEST / 422 ORDER_REJECTED")
    # 6 — persist atomically
    arrow(ax, (60, 54), (86, 54), number=6, label="kiểm tra deadline / nonce on-chain, rồi một transaction: chèn order (idempotent theo orderHash) + job")
    arrow(ax, (86, 51.2), (60, 51.2), color=RESP, ls="--", label="OK", label_xy=(73, 51.2))
    arrow(ax, (60, 47.5), (12, 47.5), color=RESP, ls="--", label="202 {orderHash, status: validated}")
    # 7 — relayer claims
    arrow(ax, (112, 41), (86, 41), number=7, label="claim job: advisory lock singleton (OPS10) + lease · kiểm tra genesis (API12)")
    arrow(ax, (86, 38.2), (112, 38.2), color=RESP, ls="--", label="job", label_xy=(99, 38.2))
    # 8/9 — simulate, then sign + send
    arrow(ax, (112, 32), (154, 32), number=8, color=RPC, ls="--", label="eth_call simulate — nếu revert ⇒ đánh dấu rejected, không gửi tx")
    arrow(ax, (112, 26.5), (154, 26.5), number=9, label="ký & gửi executeSwap bằng khoá gas #2 (SEC-S01) · lock giữ đến khi có receipt")
    # 10 — the contract is the final verifier
    self_arrow(154, 19, 10, "")
    ax.text(152.6, 19, "Router tự xác minh signer · domain · nonce theo owner · deadline · pair · minAmountOut;\ntiêu nonce · swap · revert nguyên tử",
            fontsize=7.6, color=FLOW, ha="right", va="center", zorder=11, linespacing=1.25,
            bbox=dict(boxstyle="round,pad=0.22", fc="white", ec="none", alpha=0.95))
    # 11/12 — events back to the order state
    arrow(ax, (154, 13), (134, 13), number=11, label="event Swap (log) — checkpoint + dedupe (OPS08)")
    arrow(ax, (134, 9), (86, 9), number=12, label="cập nhật order → confirmed (DApp đọc GET /orders/:orderHash)")

    # profile strip
    strip = FancyBboxPatch((2, 0.6), W - 4, 5.2, boxstyle="round,pad=0,rounding_size=0.8", fc="#FDEDEC", ec=CRIT, lw=1.2, zorder=3)
    ax.add_patch(strip)
    anchor_text(
        ax.text(
            W / 2, 4.2,
            "Mỗi profile tắt 1 control: D_missing_validation ④ (SEC-C01 → invalid-curve) · E_nonce_bias ② (SEC-N01 → HNP/lattice)"
            " · G_weak_policy ⑤ (SEC-V01: high-s; Router on-chain vẫn từ chối ⇒ rejected) · F_vulnerable_build: timing build (SEC-F01)",
            fontsize=7.6, color="#7B241C", ha="center", va="center", zorder=5,
        ),
        strip,
    )
    anchor_text(
        ax.text(
            W / 2, 1.9,
            "— lời gọi / ghi dữ liệu   ·   - - xanh: phản hồi   ·   - - xám: mô phỏng (eth_call)   ·   trạng thái: received → validated → submitted → confirmed | rejected",
            fontsize=7.2, color="#444", ha="center", va="center", zorder=5,
        ),
        strip,
    )

    return _save(fig, ax, out_dir, "transaction-flow")


OVERFLOW: list[str] = []  # texts that escaped their card on the last render (asserted empty by the tests)


def _save(fig, ax, out_dir: Path, stem: str) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    problems = check_overflow(fig, ax)
    OVERFLOW.extend(f"[{stem}] {p}" for p in problems)
    for p in problems:
        print(p)
    written = []
    for ext, kw in (("png", {"dpi": 200}), ("svg", {})):
        out = out_dir / f"{stem}.{ext}"
        fig.savefig(out, **kw)
        written.append(out)
    plt.close(fig)
    return written


def write_architecture_figures(doc_dir: Path = ROOT / "docs" / "report") -> list[Path]:
    fig_dir = Path(doc_dir) / "figures"
    return draw_architecture(fig_dir) + draw_transaction_flow(fig_dir)


if __name__ == "__main__":
    OVERFLOW.clear()
    for path in write_architecture_figures():
        print("wrote", path.relative_to(ROOT))
    if OVERFLOW:  # hình tràn thì lệnh sinh lại phải fail, không thoát 0
        raise SystemExit("architecture overflow:\n" + "\n".join(OVERFLOW))
