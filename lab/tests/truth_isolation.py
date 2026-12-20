"""Bộ canh TĨNH cho cách ly ground truth (REQ-15).

`lab/common/runner.py` và `lab/common/oracle_runner.py` cách ly ground truth ở tầng CHẠY: solver là một
subprocess chỉ nhận `--input <run_dir>` (artifact công khai), không nhận thư mục truth, và runner băm
truth + đầu vào công khai trước/sau khi solver chạy để bắt sửa đổi. Module này bổ sung nửa TĨNH của cùng
tính chất — nó đúng cho mọi track và không phụ thuộc vào việc solver có được spawn hay không:

1. bao đóng import (trên `lab.*`) của một solver KHÔNG chứa module nào sở hữu ground truth: không target,
   không cài đặt oracle, không evaluator, không harness ghi/đọc `truth_dir`;
2. không module nào trong bao đóng đó dùng định danh đặt tên ground truth (`truth_dir`, `private_key`,
   `key_fingerprint`, `class_bits`, …) hay chuỗi ký tự trỏ tới đường dẫn truth.

Điều nó KHÔNG chứng minh: solver không thể đọc thư mục truth trên đĩa. Đó là ranh giới tầng chạy và chỉ
có ở nơi solver được spawn thành subprocess (track A và D); xem docs/experiments/truth-isolation.md.

Dùng bởi `lab/tests/test_solver_truth_isolation.py`. Đối chứng âm là `lab/tests/fakes/solver_cheat_truth.py`
— nó PHẢI làm bộ dò báo động.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

from lab.common.environment import REPO_ROOT

#: Định danh đặt tên ground truth (hoặc thứ dẫn xuất trực tiếp từ nó). Dùng trong một solver = vi phạm.
#: Mọi định danh chứa `truth` đều bị cấm (truth_dir, truth_root, truth_bits, ground_truth, …) cộng các tên
#: không chứa chữ đó nhưng vẫn chỉ tới bí mật.
_NON_TRUTH_FORBIDDEN_NAMES = frozenset(
    {"private_key", "class_bits", "key_fingerprint", "secret_key", "private_scalar"}
)

#: Chuỗi ký tự trỏ tới đường dẫn/tệp truth. So khớp không phân biệt hoa thường, chỉ trên chuỗi KHÔNG phải docstring.
_FORBIDDEN_SUBSTRINGS = (
    "truth",
    "private_key",
    "class_bits",
    "key_fingerprint",
    "secret_key",
    "private_scalar",
)


def is_forbidden_name(name: str) -> bool:
    low = name.lower()
    return "truth" in low or low in _NON_TRUTH_FORBIDDEN_NAMES


def is_forbidden_literal(value: str) -> bool:
    low = value.lower()
    return any(t in low for t in _FORBIDDEN_SUBSTRINGS)

#: Module cài đặt target/oracle/evaluator/harness. Chúng giữ khoá hoặc thư mục truth mà không cần đặt tên
#: bằng định danh bị cấm (ví dụ `P256EcdhOracle._d`), nên phải liệt kê tường minh.
ORACLE_MODULES = frozenset(
    {
        "lab.track_d.oracle",
        "lab.track_d.p256_receiver",
        "lab.track_d.target",
        "lab.baselines.ecdlp.target",
        "lab.track_e.generator.target",
        "lab.common.runner",
        "lab.common.oracle_runner",
        "lab.evaluator.key_recovery",
    }
)


@dataclass(frozen=True)
class Violation:
    module: str
    line: int
    kind: str  # "name" | "literal" | "import"
    detail: str

    def __str__(self) -> str:  # pragma: no cover - chỉ để in cho người đọc
        return f"{self.module}:{self.line} [{self.kind}] {self.detail}"


def module_path(dotted: str, root: Path = REPO_ROOT) -> Path | None:
    """Tệp nguồn của module `dotted`, hoặc None khi nó không phải module trong repo."""
    p = root / (dotted.replace(".", "/") + ".py")
    if p.is_file():
        return p
    pkg = root / dotted.replace(".", "/") / "__init__.py"
    return pkg if pkg.is_file() else None


def dotted_name(path: Path, root: Path = REPO_ROOT) -> str:
    rel = path.relative_to(root).with_suffix("")
    parts = list(rel.parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _under(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
    except ValueError:
        return False
    return True


def _docstring_ids(tree: ast.AST) -> set[int]:
    """`id()` của các hằng chuỗi là docstring — chúng được phép nhắc tới truth khi giải thích."""
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = getattr(node, "body", [])
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                ids.add(id(body[0].value))
    return ids


def identifier_violations(tree: ast.AST, module: str) -> list[Violation]:
    """Định danh bị cấm (Name/Attribute/arg/keyword/tên import) và chuỗi ký tự trỏ tới truth."""
    docs = _docstring_ids(tree)
    out: list[Violation] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and is_forbidden_name(node.id):
            out.append(Violation(module, node.lineno, "name", node.id))
        elif isinstance(node, ast.Attribute) and is_forbidden_name(node.attr):
            out.append(Violation(module, node.lineno, "name", f".{node.attr}"))
        elif isinstance(node, ast.arg) and is_forbidden_name(node.arg):
            out.append(Violation(module, node.lineno, "name", f"arg {node.arg}"))
        elif isinstance(node, ast.keyword) and node.arg and is_forbidden_name(node.arg):
            out.append(Violation(module, node.lineno, "name", f"kw {node.arg}"))
        elif isinstance(node, ast.alias):
            for candidate in (node.name, node.asname):
                if candidate and is_forbidden_name(candidate.split(".")[-1]):
                    out.append(Violation(module, node.lineno, "name", f"import {candidate}"))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs:
            if is_forbidden_literal(node.value):
                out.append(Violation(module, node.lineno, "literal", node.value[:60]))
    return out


def imported_modules(tree: ast.AST) -> set[str]:
    """Mọi module `lab.*` mà cây import (kể cả `from pkg import mod` khi `mod` là module)."""
    out: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name.startswith("lab."):
                    out.add(a.name)
        elif isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("lab."):
            out.add(node.module)
            for a in node.names:
                out.add(f"{node.module}.{a.name}")
    return out


def import_violations(tree: ast.AST, module: str, truth_modules: frozenset[str]) -> list[Violation]:
    """Import (trực tiếp hay qua `from … import`) một module sở hữu ground truth."""
    out: list[Violation] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name in truth_modules:
                    out.append(Violation(module, node.lineno, "import", a.name))
        elif isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("lab."):
            for a in node.names:
                full = f"{node.module}.{a.name}"
                if full in truth_modules:
                    out.append(Violation(module, node.lineno, "import", full))
                elif node.module in truth_modules:
                    out.append(Violation(module, node.lineno, "import", node.module))
    return out


def truth_bearing_modules(root: Path = REPO_ROOT) -> frozenset[str]:
    """Module sở hữu ground truth = liệt kê tường minh + mọi module `lab.*` (ngoài `lab/tests`) dùng định
    danh/chuỗi bị cấm. `lab/tests/**` được loại trừ: đó là nơi đặt đối chứng âm."""
    found = set(ORACLE_MODULES)
    tests = root / "lab" / "tests"
    for path in sorted((root / "lab").rglob("*.py")):
        if _under(path, tests):
            continue
        if identifier_violations(ast.parse(path.read_text()), ""):
            found.add(dotted_name(path, root))
    return frozenset(found)


def solver_closure(entry: str, root: Path = REPO_ROOT) -> list[str]:
    """Bao đóng import trên `lab.*` của module solver `entry` (kể cả chính nó), sắp xếp theo tên."""
    seen: set[str] = set()
    stack = [entry]
    while stack:
        m = stack.pop()
        if m in seen:
            continue
        seen.add(m)
        p = module_path(m, root)
        if p is None:
            continue
        for imp in imported_modules(ast.parse(p.read_text())):
            if imp not in seen:
                stack.append(imp)
    return sorted(seen)


def check_solver(
    entry: str,
    root: Path = REPO_ROOT,
    truth_modules: frozenset[str] | None = None,
) -> list[Violation]:
    """Mọi vi phạm trong bao đóng import của solver `entry` (rỗng = sạch)."""
    truth = truth_bearing_modules(root) if truth_modules is None else truth_modules
    out: list[Violation] = []
    for m in solver_closure(entry, root):
        p = module_path(m, root)
        if p is None:
            continue
        tree = ast.parse(p.read_text())
        out.extend(identifier_violations(tree, m))
        out.extend(import_violations(tree, m, truth))
    return sorted(out, key=lambda v: (v.module, v.line, v.kind, v.detail))


def _str_constants(node: ast.AST) -> set[str]:
    return {
        n.value
        for n in ast.walk(node)
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value.startswith("lab.")
    }


def _callee_name(func: ast.AST) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def discover_solver_entries(root: Path = REPO_ROOT) -> frozenset[str]:
    """Module solver mà mã nguồn đăng ký với runner: tham số vị trí thứ 8 của `RunConfig(...)` và giá trị
    của hằng `SOLVER`/`SOLVERS`. Dùng để phát hiện solver mới chưa được kiểm toán."""
    entries: set[str] = set()
    tests = root / "lab" / "tests"
    for path in sorted((root / "lab").rglob("*.py")):
        if _under(path, tests):
            continue
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id in {"SOLVER", "SOLVERS"} for t in node.targets
            ):
                entries.update(_str_constants(node.value))
            if isinstance(node, ast.Call) and _callee_name(node.func) == "RunConfig" and len(node.args) >= 8:
                arg = node.args[7]
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    entries.add(arg.value)
    return frozenset(entries)


def solver_package_modules(root: Path = REPO_ROOT) -> frozenset[str]:
    """Mọi module nằm trong một gói `solver/` và mọi `solve_*.py` dưới `lab/baselines` (ngoài `lab/tests`)."""
    out: set[str] = set()
    tests = root / "lab" / "tests"
    for path in sorted((root / "lab").rglob("*.py")):
        if _under(path, tests) or path.name == "__init__.py":
            continue
        rel = path.relative_to(root / "lab")
        if "solver" in rel.parts or (rel.parts[0] == "baselines" and path.name.startswith("solve_")):
            out.add(dotted_name(path, root))
    return frozenset(out)
