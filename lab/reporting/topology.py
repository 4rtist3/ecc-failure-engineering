"""Complete deployment diagram, derived from the deployment files instead of typed by hand.

One figure, `docs/report/figures/system-topology.{png,svg}`, three panels:

  A. T1 — the compose stack `ecclab-<profile>` as a services x networks matrix read from the SAME compose
     files the Makefile hands to `docker compose` (db.yml + stack.yml + edge.yml). A service's tab on a
     network's vertical bus means "attached"; the right column lists, per container, what it publishes,
     which secret files it mounts and which bind mounts it gets. Nothing about the stack is typed here.
  B. T2 — the dev/E2E topology on the host (scripts/chain/up.sh, make db-up, scripts/e2e/dapp.sh). This is
     the only topology in which a browser wallet reaches the chain, because the compose chain publishes
     no port.
  C. The evidence pipeline: profile -> lab-switch -> stack -> cycle -> runs/ -> dashboard -> DApp.

Every hand-written fact (B, C and the per-network traffic label) carries a `(file, token)` citation that
lab/tests/test_topology_figure.py greps, so the figure cannot outlive the code it describes.

Run:  python -m lab.reporting.topology
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import yaml  # noqa: E402
from matplotlib.patches import FancyBboxPatch, Rectangle  # noqa: E402

from lab.reporting.architecture import (  # noqa: E402
    CRIT,
    Z1,
    Z2,
    Z3,
    Z4,
    Z5,
    _canvas,
    anchor_text,
    arrow,
    check_overflow,
    component,
)

ROOT = Path(__file__).resolve().parents[2]
FIG_DIR = ROOT / "docs" / "report" / "figures"

NET_ORDER = ("edge", "front", "app", "rpc", "lab")
SVC_ORDER = ("edge", "api", "relayer", "indexer", "db", "chain", "deployer", "lab-runner", "dashboard")

# What travels on each network (short label) and the file line that proves it.
TRAFFIC: dict[str, tuple[str, tuple[str, str]]] = {
    "edge": ("cổng publish → host (HTTPS :8443)", ("deploy/compose/edge.yml", "${EDGE_PORT:-8443}:8443")),
    "front": ("HTTPS /api/* → api:8080", ("deploy/nginx/edge.conf", "proxy_pass http://api:8080/")),
    "app": ("SQL → db:5432 · schema = <profile>", ("deploy/compose/stack.yml", "db:5432")),
    "rpc": ("JSON-RPC → chain:8545", ("deploy/compose/stack.yml", "RPC_URL: http://chain:8545")),
    "lab": ("dashboard đọc runs/ (mount ro)", ("deploy/compose/stack.yml", "../../runs:/w/runs:ro")),
}

# T2 (dev/E2E on the host): (name used on the figure, file, token).
T2_FACTS: tuple[tuple[str, str, str], ...] = (
    ("anvil trên host", "scripts/chain/up.sh", "--port 8545"),
    ("anvil trên host", "scripts/chain/up.sh", "--chain-id 31337"),
    ("ANVIL_HOST=bridge", "scripts/chain/lib.sh", 'local h="${ANVIL_HOST:-127.0.0.1}"'),
    ("api/relayer/indexer qua tsx :18080", "scripts/e2e/dapp.sh", "PORT=18080"),
    ("SECRETS_DIR runtime/dappe2e-secrets", "scripts/e2e/dapp.sh", "runtime/dappe2e-secrets"),
    ("PostgreSQL 127.0.0.1:55432", "deploy/compose/db.dev.yml", "127.0.0.1:55432:5432"),
    ("RPC_URL mặc định của backend", "services/backend/src/config.ts", "http://127.0.0.1:8545"),
    ("DATABASE_URL mặc định của backend", "services/backend/src/db/pool.ts", "127.0.0.1:55432"),
    ("BACKEND_URL mặc định của DApp", "apps/dapp/src/chain.ts", "http://127.0.0.1:18080"),
    ("khách hàng DApp E2E", "scripts/e2e/dapp.sh", "tests/e2e/dapp-swap.ts"),
)

# Evidence pipeline (panel C): (box title, box line, file, token).
PIPELINE: tuple[tuple[str, str, str, str], ...] = (
    ("① deploy/profiles/<p>.yaml", "nguồn sự thật duy nhất · tắt đúng 1 control", "deploy/profiles/standard.yaml", "disabled_controls"),
    ("② make lab-switch PROFILE=<p>", "export bằng chứng → down → lab-up", "scripts/ops/lab-switch.sh", 'lab-up PROFILE="$NEW"'),
    ("③ stack ecclab-<p>", "SWAP_PROFILE · profiles:ro · 1 schema DB", "deploy/compose/stack.yml", "../profiles:/app/deploy/profiles:ro"),
    ("④ lab.cycle run_cycle", "before = <p> → after = fixed · cùng solver", "lab/cycle.py", "fixed_verified"),
    ("⑤ runs/cycles/<T>-<ts>/", "cycle.json + manifest.json (sha256)", "lab/cycle.py", "cycle.json"),
    ("⑥ make dashboard", "lab.reporting.dashboard → lab-runs.json", "lab/reporting/dashboard.py", "lab-runs.json"),
    ("⑦ DApp «Kết quả lab»", "apps/dapp/public/lab/ · chỉ đọc", "apps/dapp/src/chain.ts", "/lab/lab-runs.json"),
)

_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


# ----------------------------------------------------------------------------- deployment files -> model
def interpolate(s: str) -> str:
    """Resolve `${VAR}` / `${VAR:-default}` the way the operator contract fixes them (Makefile compose-env)."""

    def rep(m: re.Match[str]) -> str:
        name, default = m.group(1), m.group(2)
        if name == "SWAP_PROFILE":
            return "<profile>"
        if name == "UIDGID":
            return "uid:gid của operator"
        return default if default is not None else f"<{name}>"

    return _VAR.sub(rep, s)


def compose_files_from_makefile(root: Path = ROOT) -> tuple[str, ...]:
    """The `-f` list of the Makefile's COMPOSE variable (continuation lines joined), read from `root`."""
    makefile = Path(root) / "Makefile"
    m = re.search(r"^COMPOSE\s*=\s*((?:.*\\\n)*.*)$", makefile.read_text(encoding="utf-8"), flags=re.M)
    if not m:
        raise RuntimeError("Makefile: no COMPOSE definition")
    joined = m.group(1).replace("\\\n", " ")
    return tuple(Path(p).name for p in re.findall(r"-f\s+(\S+)", joined))


def _read(path: Path) -> dict:
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def _merge(docs: list[dict]) -> dict:
    out: dict = {"services": {}, "networks": {}}
    for d in docs:
        for key in out:
            out[key].update(d.get(key) or {})
    return out


def _names(v) -> list[str]:
    return list(v) if isinstance(v, dict) else list(v or [])


def mount_name(host: str) -> str:
    """Short name of a mount source: the last path component (`../profiles` -> profiles) or the volume name."""
    return host.rstrip("/").split("/")[-1]


@dataclass(frozen=True)
class Service:
    name: str
    image: str
    networks: tuple[str, ...]
    ports: tuple[str, ...]  # "host:published->target"
    mounts: tuple[tuple[str, str, str], ...]  # (host, container, ro|rw)
    tmpfs: tuple[str, ...]
    user: str | None
    healthcheck: bool
    restart: str | None
    command: str | None

    @property
    def secrets(self) -> tuple[tuple[str, str, str], ...]:
        return tuple(m for m in self.mounts if "runtime/secrets" in m[0])


@dataclass(frozen=True)
class Network:
    name: str
    internal: bool
    masquerade: bool | None  # None = Docker default (on)


@dataclass(frozen=True)
class Stack:
    services: tuple[Service, ...]
    networks: tuple[Network, ...]
    files: tuple[str, ...]

    def service(self, name: str) -> Service:
        return next(s for s in self.services if s.name == name)

    def network(self, name: str) -> Network:
        return next(n for n in self.networks if n.name == name)


def _service(name: str, svc: dict) -> Service:
    build = svc.get("build")
    image = svc.get("image") or (f"build {build.get('dockerfile')}" if isinstance(build, dict) else "build")
    mounts: list[tuple[str, str, str]] = []
    for v in svc.get("volumes") or []:
        if isinstance(v, dict):
            mounts.append((interpolate(str(v.get("source", ""))), str(v.get("target", "")), "ro" if v.get("read_only") else "rw"))
            continue
        parts = interpolate(str(v)).split(":")
        if len(parts) >= 3:
            mounts.append((parts[0], parts[1], parts[2]))
        elif len(parts) == 2:
            mounts.append((parts[0], parts[1], "rw"))
    ports = []
    for p in svc.get("ports") or []:
        parts = interpolate(str(p)).split(":")
        ports.append(f"{parts[0]}:{parts[1]}→{parts[2]}" if len(parts) == 3 else interpolate(str(p)))
    cmd = svc.get("command")
    if isinstance(cmd, list):
        cmd = " ".join(map(str, cmd))
    user = svc.get("user")
    return Service(
        name=name,
        image=str(image),
        networks=tuple(_names(svc.get("networks"))),
        ports=tuple(ports),
        mounts=tuple(mounts),
        tmpfs=tuple(str(t).split(":")[0] for t in svc.get("tmpfs") or []),
        user=interpolate(str(user)) if user else None,
        healthcheck=bool(svc.get("healthcheck")),
        restart=svc.get("restart"),
        command=interpolate(str(cmd)).strip() if cmd else None,
    )


def _network(name: str, net: dict) -> Network:
    net = net or {}
    mq = (net.get("driver_opts") or {}).get("com.docker.network.bridge.enable_ip_masquerade")
    return Network(name=name, internal=bool(net.get("internal")), masquerade=None if mq is None else str(mq).lower() != "false")


def _rank(name: str, order: tuple[str, ...]) -> tuple[int, str]:
    return (order.index(name) if name in order else len(order), name)


def load_stack(files: tuple[str, ...] | None = None, root: Path = ROOT) -> Stack:
    """Merge the compose files exactly as `docker compose -f a -f b -f c` does (later files override earlier)."""
    files = files or compose_files_from_makefile(root)
    merged = _merge([_read(root / "deploy" / "compose" / f) for f in files])
    services = tuple(sorted((_service(n, s or {}) for n, s in merged["services"].items()), key=lambda s: _rank(s.name, SVC_ORDER)))
    networks = tuple(sorted((_network(n, d) for n, d in merged["networks"].items()), key=lambda n: _rank(n.name, NET_ORDER)))
    return Stack(services, networks, tuple(files))


# ----------------------------------------------------------------------------- figure
X0, LEFT_W, COL_W, RIGHT_W, ROW_H, HDR_H = 2.0, 40.0, 15.8, 53.0, 6.3, 6.4
INTERNAL, EXTERNAL = "#1E8449", "#B9770E"
OVERFLOW: list[str] = []  # texts that escaped their card on the last render (asserted empty by the tests)


def _net_color(n: Network) -> str:
    return INTERNAL if n.internal else EXTERNAL


def _wrap(text: str, width: int) -> list[str]:
    lines, cur = [], ""
    for w in text.split(" "):
        if cur and len(cur) + 1 + len(w) > width:
            lines.append(cur)
            cur = w
        else:
            cur = f"{cur} {w}".strip()
    return lines + ([cur] if cur else [])


def _marker(svc: Service) -> str:
    parts = [f"user {svc.user or 'image'}", f"health {'✓' if svc.healthcheck else '✗'}"]
    if svc.restart == "no":
        parts.append("chạy một lần")
    cmd = svc.command or ""
    if cmd:
        if "forge script" in cmd:  # the deployer's entry point is a script; name the two forge runs it performs
            cmd = "forge script Deploy.s.sol + Seed.s.sol" if "Seed.s.sol" in cmd else "forge script …"
        parts.append(cmd if len(cmd) <= 58 else cmd[:57] + "…")
    return " · ".join(parts)


def _service_lines(svc: Service) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = [(f"publish {p} — cổng duy nhất ra host", CRIT) for p in svc.ports]
    sec = svc.secrets
    if sec:
        rw = sorted({mount_name(h) for h, _, m in sec if m == "rw"})
        ro = sorted((mount_name(h), c) for h, c, m in sec if m != "rw")
        if rw:
            out.append((f"secret rw: {', '.join(rw)} → {sec[0][1].rsplit('/', 1)[0]}", CRIT))
        out.extend((f"secret ro: {h} → {c}", CRIT) for h, c in ro)
    others = [m for m in svc.mounts if m not in sec]
    ro = sorted({mount_name(h) for h, _, m in others if m == "ro"})
    rw = sorted({mount_name(h) for h, _, m in others if m != "ro"})
    if rw:
        out.append((f"mount rw: {', '.join(rw)}", "#333"))
    if ro:
        out.append((f"mount ro: {', '.join(ro)}", "#333"))
    if svc.tmpfs:
        out.append((f"tmpfs: {', '.join(t.removeprefix('/w/') for t in svc.tmpfs)}", "#333"))
    return out or [("không publish · không mount", "#777")]


def _col_center(i: int) -> float:
    return X0 + LEFT_W + i * COL_W + COL_W / 2


def _draw_matrix(ax, stack: Stack, top: float) -> float:
    """Panel A. Returns the y below the matrix (including its two derived notes)."""
    nets, svcs = stack.networks, stack.services
    n_cols = len(nets)
    total_w = LEFT_W + COL_W * n_cols + RIGHT_W
    ax.text(X0 + 1, top, "container · image · user · healthcheck · lệnh", fontsize=7.4, fontweight="bold", va="top", color="#111")
    ax.text(X0 + LEFT_W + COL_W * n_cols + 1, top, "cổng publish · tệp secret · bind mount", fontsize=7.4, fontweight="bold", va="top", color="#111")
    for i, n in enumerate(nets):
        cx, color = _col_center(i), _net_color(n)
        ax.text(cx, top + 0.1, n.name, fontsize=9, fontweight="bold", ha="center", va="top", color=color)
        kind = "internal" if n.internal else ("không internal · masquerade tắt" if n.masquerade is False else "không internal")
        ax.text(cx, top - 2.0, kind, fontsize=6.3, ha="center", va="top", color=color)
        # mạng chưa có trong TRAFFIC thì in placeholder nhìn thấy được, không để trống lặng lẽ
        label = TRAFFIC[n.name][0] if n.name in TRAFFIC else f"(chưa mô tả lưu lượng mạng {n.name})"
        for j, line in enumerate(_wrap(label, 28)):
            ax.text(cx, top - 3.4 - 1.4 * j, line, fontsize=6.2, ha="center", va="top", color="#333", style="italic")
    rows_top = top - HDR_H
    bus_bottom = rows_top - ROW_H * len(svcs) + 1.4
    for i in range(n_cols):
        ax.plot([_col_center(i)] * 2, [bus_bottom, rows_top + 0.4], color="#B5B5B5", lw=1.2, zorder=2)
    names = [n.name for n in nets]
    for r, svc in enumerate(svcs):
        y_top = rows_top - r * ROW_H
        y, h = y_top - ROW_H + 0.45, ROW_H - 0.9
        if r % 2 == 0:
            ax.add_patch(Rectangle((X0, y_top - ROW_H + 0.15), total_w, ROW_H - 0.3, fc="#F4F6F7", ec="none", zorder=0.5))
        card = dict(boxstyle="round,pad=0,rounding_size=0.7", fc="white", ec="#AAB2BD", lw=1.0, zorder=3)
        left = FancyBboxPatch((X0, y), LEFT_W - 0.5, h, **card)
        ax.add_patch(left)
        anchor_text(ax.text(X0 + 1, y_top - 0.95, svc.name, fontsize=8.4, fontweight="bold", va="top", zorder=5), left)
        anchor_text(ax.text(X0 + 1, y_top - 2.8, svc.image, fontsize=6.6, color="#555", va="top", zorder=5), left)
        anchor_text(ax.text(X0 + 1, y_top - 4.4, _marker(svc), fontsize=6.3, color="#333", va="top", zorder=5), left)
        for net in svc.networks:
            i = names.index(net)
            cx = _col_center(i)
            tab = FancyBboxPatch(
                (cx - 5.5, y + 0.3), 11, 2.1, boxstyle="round,pad=0,rounding_size=0.5", fc=_net_color(nets[i]), ec="white", lw=0.8, zorder=3
            )
            ax.add_patch(tab)
            anchor_text(
                ax.text(cx, y + 1.35, net, fontsize=6.6, fontweight="bold", color="white", ha="center", va="center", zorder=5), tab
            )
        rx = X0 + LEFT_W + COL_W * n_cols
        right = FancyBboxPatch((rx, y), RIGHT_W - 0.5, h, **card)
        ax.add_patch(right)
        for k, (line, color) in enumerate(_service_lines(svc)):
            anchor_text(ax.text(rx + 1, y_top - 0.95 - 1.25 * k, line, fontsize=6.4, color=color, va="top", zorder=5), right)
    published = [p for s in svcs for p in s.ports]
    ext = [n.name for n in nets if not n.internal]
    masq_off = [n.name for n in nets if n.masquerade is False]
    y = bus_bottom - 1.6
    line1 = f"Mạng không-internal: {', '.join(ext)}" + (f" (masquerade tắt ⇒ không NAT ra ngoài)" if masq_off else "")
    line1 += f" · mọi cổng publish bind về {', '.join(sorted({p.split(':')[0] for p in published}))} · không container nào khác có cổng ra host"
    ax.text(X0 + 1, y, line1, fontsize=6.9, color="#444", va="top")
    y -= 1.8
    ax.text(
        X0 + 1,
        y,
        "lab-runner chỉ nối `lab` + `rpc` (không nối `front`/`edge`): không gọi được api:8080 vòng qua nginx/rate-limit; các track D–G chạy in-process,",
        fontsize=6.9,
        color="#444",
        va="top",
    )
    ax.text(
        X0 + 1,
        y - 1.6,
        f"đọc `deploy/profiles/<profile>.yaml` (mount ro) và gọi RPC chain qua `lab/common/chain_rpc.py`. Thứ tự cột mạng = {', '.join(names)}; thứ tự hàng = thứ tự trong compose.",
        fontsize=6.9,
        color="#444",
        va="top",
    )
    return y - 1.6


def _polyline(ax, pts, *, lw: float = 1.5) -> None:
    """Solid polyline without a head; the caller draws the final segment with `arrow()` (routes around boxes)."""
    xs, ys = zip(*pts)
    ax.plot(xs, ys, color="#1B2631", lw=lw, zorder=8, solid_capstyle="round", solid_joinstyle="round")


#: `top` mà bố cục vẽ tay của panel B dưới đây được vẽ (khớp chiều cao panel A của stack hiện tại).
_B_TOP = 52.3


def _draw_dev_topology(ax, top: float) -> float:
    """Panel B (hand-laid, every fact cited in T2_FACTS). Returns the y below the panel.

    Mọi toạ độ dời theo `top`, nên panel B (và panel C nối sau nó) bám theo chiều cao panel A.
    """
    dy = round(top - _B_TOP, 9)  # bỏ nhiễu dấu phẩy động khi panel A đứng yên (top == _B_TOP)
    ax.text(
        X0 + 1,
        top,
        "B · T2 dev/E2E trên host (`make chain-up` · `make db-up` · `make test-dapp-e2e`): topology duy nhất mà ví trong trình duyệt tới được chain",
        fontsize=8.6,
        fontweight="bold",
        color="#111",
        va="top",
    )
    fs = 7.0
    component(
        ax,
        3,
        30 + dy,
        31,
        10,
        "Trình duyệt + ví EOA (host)",
        ["• ký EIP-712 SwapOrder · approve ERC20", "• đăng nhập JWT (EIP-191)", "• RPC thẳng tới anvil — không qua nginx"],
        Z1,
        line_fs=fs,
    )
    component(
        ax,
        45,
        38 + dy,
        41,
        10,
        "anvil — tiến trình trên host",
        ["• scripts/chain/up.sh · chain 31337", "• http://127.0.0.1:8545 (ANVIL_HOST=bridge: chỉ docker0)", "• forge script Deploy + Seed (make seed-demo)"],
        Z3,
        line_fs=fs,
    )
    component(
        ax,
        45,
        22 + dy,
        41,
        10,
        "api · relayer · indexer (tsx)",
        ["• scripts/e2e/dapp.sh · PORT=18080", "• SECRETS_DIR runtime/dappe2e-secrets (khoá dev anvil)", "• không có nginx / TLS / CSP"],
        Z2,
        line_fs=fs,
    )
    component(
        ax,
        145,
        38 + dy,
        28,
        10,
        "PostgreSQL — compose project ecclab",
        ["• db.yml + db.dev.yml", "• 127.0.0.1:55432→5432 · schema dappe2e", "• make db-up / make db-down"],
        Z5,
        line_fs=fs,
    )
    component(
        ax,
        145,
        22 + dy,
        28,
        10,
        "tests/e2e/dapp-swap.ts",
        ["• khách hàng DApp (node)", "• gọi BACKEND_URL http://127.0.0.1:18080", "• make test-dapp-e2e"],
        Z4,
        line_fs=fs,
    )
    arrow(ax, (34, 37 + dy), (45, 37 + dy), label="JSON-RPC :8545", label_xy=(39.5, 39.2 + dy))
    _polyline(ax, [(34, 33 + dy), (39.5, 33 + dy), (39.5, 25 + dy)])
    arrow(ax, (39.5, 25 + dy), (45, 25 + dy), label="HTTP :18080", label_xy=(39.5, 27.2 + dy))
    arrow(ax, (57, 32 + dy), (57, 38 + dy), label="RPC_URL 127.0.0.1:8545", label_xy=(58.2, 34.6 + dy), ha="left")
    _polyline(ax, [(86, 29 + dy), (91, 29 + dy), (91, 43 + dy)])
    arrow(ax, (91, 43 + dy), (145, 43 + dy), label="SQL :55432 (DATABASE_URL)", label_xy=(118, 45.2 + dy))
    arrow(ax, (145, 27 + dy), (86, 27 + dy), label="fetch /auth/* · /orders · /quote", label_xy=(115.5, 28.9 + dy))
    ax.text(
        X0 + 1,
        19.4 + dy,
        "Chain của T1 không publish cổng ⇒ trình duyệt không approve/swap vào chain của stack compose. Ở T1 trình duyệt chỉ đăng nhập JWT · xem lịch sử · xem kết quả lab; tấn công do lab-runner chạy.",
        fontsize=6.9,
        color="#444",
        va="top",
    )
    ax.text(
        X0 + 1,
        17.8 + dy,
        "Luồng có ví (approve → ký EIP-712 → POST /orders → relayer → chain) chỉ khép kín ở T2 (make test-dapp-e2e). Ở T2 không có nginx nên cũng không có TLS, CSP, rate limit.",
        fontsize=6.9,
        color="#444",
        va="top",
    )
    return 16.2 + dy


def _draw_pipeline(ax, top: float) -> None:
    """Panel C: the evidence pipeline (hand-laid, every step cited in PIPELINE)."""
    ax.text(X0 + 1, top, "C · Đường ống bằng chứng: từ profile tới giao diện DApp (mỗi bước có tệp kiểm chứng)", fontsize=8.6, fontweight="bold", color="#111", va="top")
    w, gap, h, y = 20.5, 4.1, 7.6, 3.4
    for i, (title, line, _, _) in enumerate(PIPELINE):
        x = X0 + 1 + i * (w + gap)
        component(ax, x, y, w, h, title, [line], Z4, title_fs=7.2, line_fs=6.2)
        if i:
            arrow(ax, (x - gap, y + h / 2), (x, y + h / 2))


def draw_topology(out_dir: Path = FIG_DIR) -> list[Path]:
    OVERFLOW.clear()  # mỗi lần vẽ tính lại từ đầu, không nối vào kết quả của lần vẽ trước
    stack = load_stack()
    W, H = 176, 128
    fig, ax = _canvas(W, H)
    nets = stack.networks
    published = [p for s in stack.services for p in s.ports]
    ext = [n.name for n in nets if not n.internal]
    ax.text(
        W / 2,
        H - 2.0,
        "Sơ đồ triển khai hoàn chỉnh — đọc từ deploy/compose · Makefile · scripts (lab/reporting/topology.py), không vẽ tay",
        fontsize=13.5,
        fontweight="bold",
        ha="center",
        va="center",
    )
    ax.text(
        W / 2,
        H - 4.8,
        f"A · T1 stack compose `ecclab-<profile>`: {len(stack.services)} container · {len(nets)} mạng ({len(nets) - len(ext)} internal) · "
        f"cổng publish: {', '.join(published)} — một stack riêng cho mỗi profile, đổi bằng make lab-switch",
        fontsize=8.2,
        color="#444",
        ha="center",
        va="center",
    )
    y = _draw_matrix(ax, stack, H - 7.4)
    y = _draw_dev_topology(ax, y - 1.6)
    _draw_pipeline(ax, y - 0.4)

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    problems = check_overflow(fig, ax)
    OVERFLOW.extend(f"[system-topology] {p}" for p in problems)
    written = []
    for ext_, kw in (("png", {"dpi": 200}), ("svg", {})):
        out = out_dir / f"system-topology.{ext_}"
        fig.savefig(out, **kw)
        written.append(out)
    plt.close(fig)
    return written


if __name__ == "__main__":
    for path in draw_topology():
        print("wrote", path.relative_to(ROOT))
    if OVERFLOW:  # hình tràn thì lệnh sinh lại phải fail, không thoát 0
        raise SystemExit("system-topology overflow:\n" + "\n".join(OVERFLOW))
