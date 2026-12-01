# M1 — Nền tảng & khung thực nghiệm: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Dựng monorepo `ecc-failure-engineering`, chốt thiết kế (A01–A03), schema chung, golden vector EIP-712 khớp 3 phía, và khung thí nghiệm (manifest → runner → cách ly ground truth → evaluator → report) chạy thật với baseline ECDLP toy; kèm spike khả thi E/F/H.

**Architecture:** Repo đặt tại `/Users/fatu/Documents/cao hoc/mmh/ecc-failure-engineering/`. TypeScript (pnpm workspace) cho schema/vector phía client-backend, Foundry cho Solidity, Python 3.12 (package `lab`) cho toàn bộ lab. Runner Python gọi target (adapter, cùng tiến trình) và solver (tiến trình con, env bị lọc, cwd là thư mục public); evaluator đọc truth từ root riêng.

**Tech Stack:** pnpm 11, Node 22 LTS, TypeScript 5, vitest, ajv 8, viem 2; Foundry (forge-std, OpenZeppelin Contracts v5); Python 3.12 qua uv, pytest, jsonschema, eth-account, cryptography, fpylll (Task 10).

**Spec:** [Roadmap](2026-12-01-roadmap-topic14.md); [01 Đặc tả](../../ke_hoach_chi_tiet/01_DAC_TA_HE_THONG.md) §1.1, §2.1, §3.1, §8; [02 Danh sách công việc](../../ke_hoach_chi_tiet/02_DANH_SACH_CONG_VIEC.md) A01–A07, L01–L03, L05–L07; [03 Kiểm thử](../../ke_hoach_chi_tiet/03_KIEM_THU_VA_NGHIEM_THU.md) EV01–EV12, gate Q0.

## Global Constraints

- Repo root: `ecc-failure-engineering/`; mọi đường dẫn dưới đây tương đối với root.
- `runtime/` (truth, secret, raw tx) bị `.gitignore`; `runs/` chỉ chứa evidence công khai.
- Số nguyên uint256/scalar trong JSON là chuỗi thập phân, pattern `^(0|[1-9][0-9]{0,77})$`.
- EIP-712 domain cố định cho vector: name `ECCLabSwapRouter`, version `1`, chainId `31337`, verifyingContract `0x5FbDB2315678afecb367f032d93F642f64180aa3`.
- Type: `SwapOrder(address owner,address tokenIn,address tokenOut,uint256 amountIn,uint256 minAmountOut,address recipient,uint256 nonce,uint256 deadline)`.
- Strict policy: `s <= n/2` (secp256k1), `v ∈ {27,28}`; high-s bị từ chối.
- Run status: `created, preparing, running, evaluating, completed, failed, timed_out, cancelled`. Outcome: `recovered, not_recovered, detected, not_detected, inconclusive`.
- Artifact chuẩn của run: `manifest.json, observations.jsonl, metrics.json, evaluation.json, environment.json, stdout.log, stderr.log, report.md`.
- Khóa test dùng khóa mặc định công khai của anvil (account #0, #1); không dùng khóa thật.

## Review Focus

- `amountIn` = `2^256-1` dạng chuỗi phải hợp lệ, dạng số JSON phải bị schema từ chối → test ở Task 3.
- Chữ ký high-s của cùng order phải bị cả TS, Python, Solidity từ chối → vector `high_s` ở Task 4.
- Manifest có `relative_path` chứa `..` hoặc đường dẫn tuyệt đối → `verify_manifest` báo lỗi → test ở Task 6.
- Solver crash/timeout vẫn phải để lại `manifest.json` với status `failed`/`timed_out` → test ở Task 7.
- Report không được chứa private key ở bất kỳ dạng nào (thập phân, hex) → test ở Task 8.

---

### Task 1: Requirements map, threat model, ADR (A01–A03)

**Files:**
- Create: `docs/requirements/requirements-map.md`, `docs/threat-model/threat-model.md`
- Create: `docs/adr/0001-monorepo.md`, `0002-foundry.md`, `0003-jwe-envelope.md`, `0004-order-nonce.md`, `0005-pool-formula.md`, `0006-evidence-format.md`

- [ ] **Step 1:** `requirements-map.md` là bảng `REQ-xx | mục proposal | gói 02 | ca test 03`; mỗi yêu cầu bắt buộc của proposal (4 track, 6 CVE, D1–D7, thống kê CI 95%/p-value, deliverables §5.2, luồng swap §7.4, quy tắc an toàn §7.5) có ít nhất một dòng.
- [ ] **Step 2:** `threat-model.md`: 5 zone (proposal §2.1), tài sản (§2.2), năng lực attacker theo từng track D/E/F/G, những gì ngoài phạm vi (fault, power/EM, HSM vật lý, MEV).
- [ ] **Step 3:** Viết 6 ADR (Context / Decision / Consequences), các quyết định cố định: Foundry + anvil chain 31337; JWE `ECDH-ES`+`A256GCM` P-256 với thư viện `jose`; order nonce là counter tuần tự theo owner tại Router; pool constant-product, fee `3/1000`, `MINIMUM_LIQUIDITY = 1000` khóa vĩnh viễn, làm tròn xuống; evidence JSON/JSONL + manifest SHA-256.
- [ ] **Step 4:** Kiểm: mọi dòng REQ có cột gói và ca test không trống (`grep -c '| *|' docs/requirements/requirements-map.md` trả `0`).
- [ ] **Step 5:** Commit `docs: requirements map, threat model, ADR 0001-0006`.

### Task 2: Khởi tạo monorepo và `make doctor` (A04)

**Files:**
- Create: `package.json`, `pnpm-workspace.yaml` (`packages/*`, `apps/*`, `services/*`), `.nvmrc` (`22`), `tsconfig.base.json`, `.gitignore`
- Create: `pyproject.toml` (project `ecclab`, `requires-python = ">=3.12"`, package `lab`), `lab/__init__.py`, `lab/tests/test_smoke.py`
- Create: `contracts/foundry.toml` (`solc = "0.8.28"`, `fs_permissions = [{access="read", path="../packages/crypto-vectors"}]`), `contracts/test/Smoke.t.sol`
- Create: `scripts/doctor/doctor.sh`, `Makefile`

**Interfaces:**
- Produces: `make doctor`, `make test` (= `test-ts test-py test-sol`), `make test-py`, `make test-ts`, `make test-sol`.

- [ ] **Step 1:** Cài toolchain: `brew install uv postgresql@16`, `uv python install 3.12`, `git init`, `forge install foundry-rs/forge-std OpenZeppelin/openzeppelin-contracts@v5.1.0 --root contracts`.
- [ ] **Step 2:** `doctor.sh` in phiên bản và thoát mã ≠ 0 nếu thiếu: node major 22, pnpm, uv, python 3.12 (qua `uv run python`), forge, anvil, docker, psql. Không in biến môi trường.
- [ ] **Step 3:** Smoke test mỗi ngôn ngữ: `test_smoke.py` (`import lab`), `packages/schemas/test/smoke.test.ts`, `Smoke.t.sol` (`assertTrue(true)`).
- [ ] **Step 4:** Chạy `make doctor && make test` → exit 0, 3 suite đều PASS.
- [ ] **Step 5:** `.gitignore` gồm `runtime/`, `.env*`, `node_modules/`, `contracts/out/`, `contracts/cache/`, `.venv/`. Kiểm: `git check-ignore runtime/truth/x` in ra đường dẫn.
- [ ] **Step 6:** Commit `chore: bootstrap monorepo and doctor`.

### Task 3: Schema dùng chung (A05)

**Files:**
- Create: `packages/schemas/order/swap-order.schema.json`, `packages/schemas/envelope/order-payload.schema.json`, `packages/schemas/run/run-manifest.schema.json`, `packages/schemas/evidence/evidence-artifact.schema.json`
- Create: `packages/schemas/fixtures/valid/<schema>__<case>.json`, `packages/schemas/fixtures/invalid/<schema>__<case>.json`
- Create: `packages/schemas/src/index.ts` (export `validate(schemaName, data): {ok: boolean, errors: string[]}`)
- Test: `packages/schemas/test/fixtures.test.ts`, `lab/tests/test_schemas.py`

**Interfaces:**
- Produces: schema name `swap-order | order-payload | run-manifest | evidence-artifact`; Python `lab.common.schemas.validate(name: str, data: dict) -> list[str]` (rỗng = hợp lệ).

- [ ] **Step 1: Viết fixtures + test hai phía.** Cả TS và Python duyệt `fixtures/valid` (expect hợp lệ) và `fixtures/invalid` (expect lỗi), schema lấy từ tiền tố tên file. Fixtures tối thiểu:
  - valid: `swap-order__basic`, `swap-order__max_uint` (`amountIn = "115792089237316195423570985008687907853269984665640564039457584007913129639935"`), `order-payload__basic` (`schemaVersion: 1`, order, `signature` 65 byte hex), `run-manifest__baseline_a`, `evidence-artifact__basic`.
  - invalid: `swap-order__amount_as_number` (`amountIn: 1000`), `swap-order__leading_zero` (`"01"`), `swap-order__bad_address`, `swap-order__extra_field`, `order-payload__short_signature`, `run-manifest__unknown_status`, `evidence-artifact__abs_path` (`relative_path: "/etc/passwd"`), `evidence-artifact__dotdot` (`"../x"`).
- [ ] **Step 2:** Chạy `make test-ts test-py` → FAIL (schema chưa có).
- [ ] **Step 3:** Viết 4 schema (draft 2020-12, `additionalProperties: false`). uint256 dùng pattern ở Global Constraints; address `^0x[0-9a-fA-F]{40}$`; signature `^0x[0-9a-fA-F]{130}$`; `relative_path` pattern `^(?!/)(?!.*(^|/)\.\.(/|$))[A-Za-z0-9._/-]+$`; `run-manifest` gồm `run_id, track, profile (standard|vulnerable|fixed), source_type (synthetic|historical|ctf-style), curve, build, seed, sample_count, status, outcome, created_at, artifacts[]` (mỗi phần tử theo evidence-artifact: `artifact_id, relative_path, sha256, size, media_type`).
- [ ] **Step 4:** `make test-ts test-py` → PASS, số fixture TS = số fixture Python.
- [ ] **Step 5:** Commit `feat(schemas): shared JSON schemas with cross-language fixtures`.

### Task 4: Golden vector EIP-712 khớp TS / Python / Solidity (A06)

**Files:**
- Create: `packages/crypto-vectors/scripts/generate.ts`, `packages/crypto-vectors/eip712-swap-order.json`
- Create: `packages/crypto-vectors/test/verify.test.ts`, `lab/tests/test_eip712_vectors.py`
- Create: `contracts/src/libraries/SwapOrderLib.sol`, `contracts/test/SwapOrderVectors.t.sol`

**Interfaces:**
- Produces: file vector `{domain, types, cases: [{id, order, signer, digest, signature, expect}]}` với `expect ∈ {"valid", "reject_high_s", "signer_mismatch"}`; Solidity `library SwapOrderLib { struct SwapOrder {...8 trường theo thứ tự type...}; bytes32 constant SWAP_ORDER_TYPEHASH; function hash(SwapOrder memory o) internal pure returns (bytes32); function digest(bytes32 domainSeparator, SwapOrder memory o) internal pure returns (bytes32); }` — Router ở M2 dùng lại.

- [ ] **Step 1:** `generate.ts` dùng viem `signTypedData` với khóa anvil #0 và #1, ghi các case: `valid_basic`, `valid_max_amount`, `valid_other_signer`, `high_s` (lấy `valid_basic`, thay `s' = n - s`, đảo v), `tampered_recipient` (đổi recipient sau khi ký, `expect: signer_mismatch`). `digest` tính bằng `hashTypedData`. Chạy `pnpm --filter crypto-vectors generate` và commit file JSON (file là fixture cố định, không sinh lại trong test).
- [ ] **Step 2: Viết test ba phía.** Mỗi phía, với mỗi case: tính lại digest từ `domain`+`order` và assert bằng `digest` trong file; với `valid*` assert recover ra `signer`; với `high_s` assert verifier strict từ chối (TS: tự kiểm `s <= n/2` trước `recoverAddress`; Python: `eth_account` + kiểm `s`; Solidity: `ECDSA.tryRecover` trả `InvalidSignatureS`); với `signer_mismatch` assert địa chỉ recover ≠ `signer`. Solidity đọc file bằng `vm.readFile("../packages/crypto-vectors/eip712-swap-order.json")` + `vm.parseJson`.
- [ ] **Step 3:** Chạy `make test` → FAIL ở Python/Solidity (chưa có SwapOrderLib/hàm hash).
- [ ] **Step 4:** Viết `SwapOrderLib.sol` và hàm Python `lab.common.eip712.swap_order_digest(domain: dict, order: dict) -> bytes`.
- [ ] **Step 5:** `make test` → PASS cả 3 phía, mọi case.
- [ ] **Step 6:** Commit `feat(vectors): EIP-712 SwapOrder golden vectors verified in TS, Python, Solidity`.

### Task 5: Số học đường cong toy và tham số D1

**Files:**
- Create: `lab/common/ec.py`, `lab/common/curves.py`, `lab/tools/gen_toy_curves.py`, `data/public-corpus/D1/curves.json`
- Test: `lab/tests/test_ec.py`

**Interfaces:**
- Produces: `@dataclass(frozen=True) class Curve(name: str, p: int, a: int, b: int, G: tuple[int, int], n: int, h: int)`; `Point = tuple[int, int] | None` (None = điểm vô cực); `is_on_curve(c: Curve, P: Point) -> bool`; `add(c, P, Q) -> Point`; `neg(c, P) -> Point`; `mul(c, k: int, P: Point) -> Point` (double-and-add, KHÔNG constant-time, chỉ dùng toy/lab); `count_points(p: int, a: int, b: int) -> int` (brute force, chỉ cho `p < 2**22`); `load_d1(path=None) -> dict[str, Curve]`; hằng `TOY17 = Curve("toy17", 17, 2, 2, (5, 1), 19, 1)`. Curve toy trong D1 đặt tên `toy16, toy20, toy24, toy28, toy32` theo số bit của `p`.

- [ ] **Step 1: Viết test.** `test_toy17_order`: `mul(TOY17, 19, G) is None` và `mul(TOY17, k, G) is not None` với `k` 1..18; `test_add_identity_and_inverse`: `add(c, P, None) == P`, `add(c, P, neg(c, P)) is None`; `test_doubling_vertical_tangent`: điểm có `y = 0` nhân đôi ra None; `test_count_points_toy17`: `count_points(17, 2, 2) == 19`; `test_d1_curves_consistent`: với mọi curve trong D1, `is_on_curve(G)`, `mul(n, G) is None`, `n` là số nguyên tố (Miller–Rabin 32 vòng), `|p + 1 - n*h| <= 2*isqrt(p)` (Hasse); `test_d1_has_sizes`: D1 có ít nhất một curve prime-order cho mỗi cỡ bit `p` ∈ {16, 20, 24, 28, 32}; `test_d1_standard_entries`: D1 chứa `P-256`, `secp256k1`, `P-521` với tham số lấy từ `cryptography`/SEC 2 và `is_on_curve(G)`.
- [ ] **Step 2:** `make test-py` → FAIL.
- [ ] **Step 3:** Cài `ec.py`, `curves.py`. `gen_toy_curves.py --bits B --seed S` dò `(a, b)` ngẫu nhiên có seed, dùng `count_points` cho `B ≤ 20`; với `B ∈ {24, 28, 32}` sinh qua SageMath container (`docker run --rm sagemath/sagemath sage -c ...`, `EllipticCurve(GF(p),[a,b]).order()`), ghi kết quả vào `curves.json` kèm `generator: "brute|sage"`, `seed`.
- [ ] **Step 4:** `make test-py` → PASS.
- [ ] **Step 5:** Commit `feat(lab): toy EC arithmetic and D1 curve parameters`.

### Task 6: Manifest và hash (L01)

**Files:**
- Create: `lab/common/manifest.py`
- Test: `lab/tests/test_manifest.py`

**Interfaces:**
- Consumes: `lab.common.schemas.validate` (Task 3).
- Produces: `@dataclass class RunMeta(run_id, track, profile, source_type, curve, build, seed: int, sample_count: int, status: str, outcome: str | None)`; `sha256_file(path: Path) -> str`; `write_manifest(run_dir: Path, meta: RunMeta) -> Path` (liệt kê mọi file dưới `run_dir` trừ `manifest.json`, sort theo path); `verify_manifest(run_dir: Path) -> list[str]` (rỗng = hợp lệ).

- [ ] **Step 1: Viết test.** `test_roundtrip`: ghi 2 artifact, `write_manifest`, `verify_manifest == []`, manifest qua `validate("run-manifest", ...)`; `test_detects_modified` (sửa 1 byte → lỗi chứa tên file); `test_detects_missing`; `test_detects_extra_file`; `test_rejects_path_escape` (manifest sửa tay `relative_path: "../outside"` → lỗi, không đọc file ngoài); `test_rejects_symlink_out` (symlink trỏ ra ngoài run_dir → lỗi).
- [ ] **Step 2:** Chạy → FAIL. **Step 3:** Cài `manifest.py`; giải quyết path bằng `resolve()` và kiểm `is_relative_to(run_dir.resolve())`. **Step 4:** Chạy → PASS.
- [ ] **Step 5:** Commit `feat(lab): run manifest with sha256 verification`.

### Task 7: Adapter, runner, cách ly ground truth (L02, L03)

**Files:**
- Create: `lab/common/adapter.py`, `lab/common/runner.py`, `lab/common/environment.py`
- Create: `lab/tests/fakes/{fake_adapter.py, solver_ok.py, solver_crash.py, solver_sleep.py, solver_peek.py}`
- Test: `lab/tests/test_runner.py`

**Interfaces:**
- Consumes: `write_manifest`, `RunMeta` (Task 6).
- Produces:
  - `@dataclass class AdapterInfo(scheme: str, curve: str, source_type: str, build: str, operations: list[str])`
  - `class Adapter(Protocol)`: `describe() -> AdapterInfo`; `prepare(config: dict, truth_dir: Path) -> None`; `execute(public_dir: Path) -> None` (ghi `observations.jsonl`); `collect() -> dict`; `cleanup() -> None`
  - `@dataclass class RunConfig(track: str, profile: str, source_type: str, curve: str, seed: int, sample_count: int, budget_seconds: float, solver_module: str, params: dict)`
  - `Evaluator = Callable[[Path, Path, RunConfig], Evaluation]` (args: `public_dir`, `truth_dir`, cfg); `Evaluation` định nghĩa ở Task 8 (`lab/evaluator/types.py`, tạo stub ở task này)
  - `new_run_id(track: str) -> str` dạng `"{track}-{YYYYMMDDTHHMMSSZ}-{6 hex}"`
  - `run_experiment(cfg: RunConfig, adapter: Adapter, evaluator: Evaluator, *, runs_root: Path, truth_root: Path) -> RunResult`; `@dataclass class RunResult(run_id: str, status: str, outcome: str | None, run_dir: Path)`
  - Bố cục: `runs_root/<run_id>/` (public + artifact chuẩn), `truth_root/<run_id>/` (chỉ adapter ghi, chỉ evaluator đọc). Solver chạy `python -m <solver_module> --input <run_dir> --out <run_dir>/candidate.json`, `cwd=run_dir`, env chỉ gồm `PATH`, `PYTHONPATH`, `PYTHONHASHSEED`, timeout = `budget_seconds`.

- [ ] **Step 1: Viết test** (dùng `tmp_path`, `truth_root` và `runs_root` là hai thư mục anh em):
  - `test_happy_path`: status `completed`, có đủ 8 artifact chuẩn (report.md tạo ở Task 8 — task này assert 7 cái còn lại), `verify_manifest == []`.
  - `test_truth_not_in_public`: không file nào dưới `run_dir` có nội dung chứa secret mà fake adapter ghi vào truth.
  - `test_solver_env_scrubbed`: `solver_peek.py` ghi `sorted(os.environ)` và `os.getcwd()` vào candidate; assert không có biến chứa `TRUTH`, cwd là `run_dir`; đặt `os.environ["ECCLAB_TRUTH_ROOT"]` trong test trước khi chạy để chắc nó bị lọc.
  - `test_solver_crash`: status `failed`, outcome `inconclusive`, `stderr.log` tồn tại, manifest vẫn hợp lệ.
  - `test_solver_timeout`: `budget_seconds=0.5`, `solver_sleep` ngủ 5 s → status `timed_out`, thời gian chạy < 3 s.
  - `test_adapter_prepare_raises`: status `failed`, `cleanup()` vẫn được gọi.
  - `test_environment_json`: có `python`, `platform.machine`, `platform.system`, `cpu_model`, `git_commit`, `seed`.
- [ ] **Step 2:** Chạy → FAIL. **Step 3:** Cài runner; chuyển trạng thái `created → preparing → running → evaluating → completed|failed|timed_out`, `cleanup()` trong `finally`, manifest ghi trong `finally`. **Step 4:** Chạy → PASS.
- [ ] **Step 5:** Ghi giới hạn vào `docs/experiments/truth-isolation.md`: cách ly bằng bố cục thư mục + env + cwd, chưa phải sandbox OS; solver độc hại vẫn đọc được file nếu biết đường dẫn tuyệt đối → evaluator luôn xác minh candidate bằng toán (Task 8), không tin solver.
- [ ] **Step 6:** Commit `feat(lab): adapter protocol, runner, truth isolation`.

### Task 8: Evaluator khôi phục khóa và report tối thiểu (L05, L06)

**Files:**
- Create: `lab/evaluator/types.py`, `lab/evaluator/key_recovery.py`, `lab/reporting/report.py`
- Test: `lab/tests/test_evaluator.py`, `lab/tests/test_report.py`

**Interfaces:**
- Consumes: `Curve`, `mul` (Task 5); bố cục run (Task 7).
- Produces: `@dataclass class Evaluation(outcome: str, verified: bool, detail: dict)`; `evaluate_key_recovery(public_dir: Path, truth_dir: Path, cfg: RunConfig) -> Evaluation` — đọc `candidate.json` (`{"d": "<decimal>"}` hoặc `{"d": null}`), `Q` từ observations công khai, xác minh `mul(c, d, G) == Q`, rồi so `sha256(d)` với `truth_dir/key_fingerprint`; `write_report(run_dir: Path) -> Path`.

- [ ] **Step 1: Viết test.** `test_correct_candidate` → `recovered`, `verified=True`; `test_wrong_candidate` → `not_recovered`, `detail.reason == "dG != Q"`; `test_null_candidate` → `not_recovered`; `test_malformed_candidate` (không phải JSON, d âm, `d >= n`) → `inconclusive`, không raise; `test_candidate_matches_Q_but_not_truth` (truth fingerprint khác) → `inconclusive` và `detail.reason == "truth_mismatch"`; `test_report_has_no_secret`: sinh run thật, đọc truth `d`, assert `str(d)`, `hex(d)`, `format(d, "x")` đều không xuất hiện trong `report.md`, `evaluation.json`, `metrics.json`; `test_report_sections`: report có các mục `Run`, `Environment`, `Metrics`, `Evaluation`, `Limitations`, và in đúng status/outcome.
- [ ] **Step 2:** Chạy → FAIL. **Step 3:** Cài. `evaluation.json` chỉ chứa `outcome, verified, detail` (detail không chứa d). **Step 4:** Chạy → PASS (gồm cả test Task 7 về đủ 8 artifact).
- [ ] **Step 5:** Commit `feat(lab): key-recovery evaluator and run report`.

### Task 9: Baseline A — ECDLP toy end-to-end (L07 phần A)

**Files:**
- Create: `lab/baselines/ecdlp/target.py` (`class EcdlpToyTarget(Adapter)`), `lab/baselines/ecdlp/bsgs.py`, `lab/baselines/ecdlp/rho.py`, `lab/baselines/ecdlp/solve_bsgs.py`, `lab/baselines/ecdlp/solve_rho.py`, `lab/cli.py`
- Test: `lab/tests/test_ecdlp.py`

**Interfaces:**
- Consumes: Task 5–8.
- Produces: `bsgs(c: Curve, G: Point, Q: Point, n: int) -> tuple[int | None, int]` (d, số phép nhóm); `pollard_rho(c: Curve, G: Point, Q: Point, n: int, seed: int, max_steps: int) -> tuple[int | None, int]`; CLI `uv run python -m lab.cli run --track A --curve <name> --solver bsgs|rho --seed <int> --budget <s>` in `run_id status outcome`; `uv run python -m lab.cli sweep-a --bits 16,20,24 --trials 20` ghi `runs/sweeps/A-<ts>/summary.csv` (`bits, solver, trial, outcome, group_ops, seconds`).

- [ ] **Step 1: Viết test.** `test_bsgs_toy17_all_keys`: với mọi `d` 1..18 trên TOY17, `bsgs` trả đúng `d`; `test_rho_toy17`: với 18 khóa, `pollard_rho(seed=0..)` trả đúng `d` hoặc None, tỷ lệ đúng ≥ 0.9; `test_rho_d1_20bit`: 10 khóa ngẫu nhiên seed cố định trên curve 20-bit đều đúng trong `max_steps = 50 * isqrt(n)`; `test_cli_end_to_end`: chạy CLI trên curve 16-bit → exit 0, outcome `recovered`, `verify_manifest == []`; `test_target_writes_truth_only_to_truth_dir`.
- [ ] **Step 2:** Chạy → FAIL. **Step 3:** Cài (rho dùng phân hoạch 3 nhánh kiểu Teske hoặc Floyd; ghi số phép nhóm vào `metrics.json`). **Step 4:** Chạy → PASS.
- [ ] **Step 5:** Chạy `sweep-a --bits 16,20,24 --trials 20` và lưu kết quả; kiểm median `group_ops` tăng xấp xỉ `√n` (tỷ số giữa hai cỡ liên tiếp trong khoảng `[2, 8]` cho mỗi 4 bit). Ghi kết luận + giới hạn ("không ngoại suy sang curve chuẩn") vào `docs/experiments/baseline-a.md`.
- [ ] **Step 6:** Commit `feat(lab): baseline A toy ECDLP (BSGS, Pollard rho) end-to-end`.

### Task 10: Spike khả thi E/F/H (A07)

**Files:**
- Create: `lab/spikes/hnp_smoke.py`, `lab/tests/test_hnp_smoke.py` (marker `slow`), `docs/experiments/A07-feasibility.md`

- [ ] **Step 1: Viết test.** `test_hnp_smoke_secp256k1`: sinh khóa secp256k1 seed cố định, 60 chữ ký ECDSA với nonce có 8 bit cao bằng 0 (ký bằng toán thuần Python, không qua thư viện), dựng lưới HNP chuẩn (Boneh–Venkatesan, embedding Kannan), chạy `fpylll` LLL rồi BKZ-20 nếu cần; assert tìm được `d` thỏa `d·G == Q` trong < 120 s. Chạy: `uv run pytest -m slow lab/tests/test_hnp_smoke.py`.
- [ ] **Step 2:** `uv add fpylll` (nếu wheel arm64 không có, dùng conda-forge hoặc container `sagemath/sagemath`; ghi cách nào chạy được). Chạy test → FAIL, rồi cài `hnp_smoke.py` → PASS. Đây chỉ là smoke; solver thật viết ở M6.
- [ ] **Step 3:** `A07-feasibility.md` gồm 3 bảng có cột `mục | đã thử | kết quả | quyết định`:
  - HNP: phiên bản fpylll, thời gian smoke, số chữ ký tối thiểu thấy được.
  - Timing (Track F): chạy `clock_gettime`/`mach_absolute_time` 1e6 lần trên M1, ghi độ phân giải và độ lệch; chốt host đo (Linux x86_64 hay M1 kèm giới hạn).
  - Build historical: thử build trong Docker PuTTY 0.80 & 0.81, OpenSSL trước/sau fix CVE-2024-13176, go-jose bản lỗi CVE-2016-9121, Bouncy Castle bản lỗi CVE-2015-7940, pyca/cryptography và node-forge theo advisory CVE-2026-26007/CVE-2026-33895 — mỗi dòng ghi phiên bản lấy từ advisory gốc (kèm URL), trạng thái `built | failed | not_tried`.
- [ ] **Step 4:** Kiểm gate Q0 ([03 §9](../../ke_hoach_chi_tiet/03_KIEM_THU_VA_NGHIEM_THU.md)): requirements, threat model, schema, ADR, golden vector nhất quán → ghi `Q0: PASS|CONDITIONAL (thiếu: …)` vào cuối `A07-feasibility.md`. Đánh dấu checkbox các gói A01–A07, L01–L03, L05, L07(A) trong 02.
- [ ] **Step 5:** Commit `docs(experiments): A07 feasibility spike and Q0 gate`.

---

**Xong M1 khi:** `make doctor && make test && uv run pytest -m slow` đều xanh; `uv run python -m lab.cli run --track A --curve toy16 --solver rho --seed 1 --budget 30` cho outcome `recovered` với manifest hợp lệ; Q0 đã ghi trạng thái. Bước tiếp theo: viết plan chi tiết M2 (chain & hợp đồng) dùng lại `SwapOrderLib.sol` và golden vectors.
