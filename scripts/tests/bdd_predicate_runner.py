#!/usr/bin/env python3
"""Chạy `bdd-predicate` (malb/bdd-predicate) mà KHÔNG sửa một tệp nào của bản clone.

Vì sao cần tệp này. `usvp.py` của bdd-predicate import G6K ở mức mô-đun, nhưng G6K không dựng được trên
host aarch64: `kernel/simd.h` của nó `#include <immintrin.h>` không điều kiện, tức là chỉ x86. Khi đó
`ecdsa_cli.py` hỏng ngay ở bước import, kể cả khi chỉ định dùng solver liệt kê.

Tệp này đặt một mô-đun `g6k` giả vào `sys.modules` TRƯỚC khi import công cụ. Mọi tên mà `usvp.py` cần đều
có mặt, nhưng gọi vào bất kỳ hàm sàng nào cũng ném `RuntimeError` — không có đường nào chạy im lặng. Các
solver liệt kê (`enum_pred`, `bkz-enum`) chỉ dùng fpylll nên không bị ảnh hưởng; các solver sàng
(`bkz-sieve`, `sieve_pred`) sẽ hỏng nếu bị gọi, và điều đó được ghi lại trong log đo đạc.

Ngoài ra `multiprocessing_logging` yêu cầu start method `fork`, mà Python 3.14 không còn đặt `fork` làm mặc
định trên Linux; tệp này đặt lại bằng `set_start_method("fork", force=True)`.

Bản clone giữ nguyên byte: driver chỉ thêm `sys.modules` và `sys.path`, không ghi vào thư mục công cụ
(`sys.dont_write_bytecode = True` nên cũng không để lại `__pycache__` trong bản clone).

Cách dùng (do `scripts/tests/external_crosscheck_bdd.py` gọi):

    python bdd_predicate_runner.py <tool_dir> solve -c secp256k1 -a enum_pred <tệp vào>
"""

from __future__ import annotations

import multiprocessing
import pathlib
import runpy
import sys
import types

sys.dont_write_bytecode = True


def _refuse(name: str):
    def f(*_args, **_kwds):
        raise RuntimeError(
            f"g6k.{name} không dùng được trên host này: kernel G6K cần <immintrin.h> (chỉ x86); "
            "driver chỉ nạp phần liệt kê của bdd-predicate"
        )

    return f


def install_g6k_stub() -> None:
    """Đặt một `g6k` giả vào `sys.modules`; mọi lời gọi thật đều ném lỗi."""
    g6k = types.ModuleType("g6k")
    g6k.Siever = type("Siever", (), {"__init__": _refuse("Siever")})
    # Mọi lớp đều từ chối ngay ở `__init__`: một lớp rỗng sẽ cho `SieverParams(threads=…)` qua được rồi
    # mới hỏng ở dòng sau bằng một `TypeError` trông như lỗi của driver chứ không phải lời từ chối.
    g6k.SieverParams = type("SieverParams", (), {"__init__": _refuse("SieverParams")})

    algorithms = types.ModuleType("g6k.algorithms")
    workout = types.ModuleType("g6k.algorithms.workout")
    workout.workout = _refuse("algorithms.workout.workout")
    bkz = types.ModuleType("g6k.algorithms.bkz")
    bkz.pump_n_jump_bkz_tour = _refuse("algorithms.bkz.pump_n_jump_bkz_tour")

    siever = types.ModuleType("g6k.siever")

    class SaturationError(Exception):
        pass

    siever.SaturationError = SaturationError

    utils = types.ModuleType("g6k.utils")
    stats = types.ModuleType("g6k.utils.stats")
    stats.SieveTreeTracer = type("SieveTreeTracer", (), {"__init__": _refuse("SieveTreeTracer")})

    for name, module in (
        ("g6k", g6k),
        ("g6k.algorithms", algorithms),
        ("g6k.algorithms.workout", workout),
        ("g6k.algorithms.bkz", bkz),
        ("g6k.siever", siever),
        ("g6k.utils", utils),
        ("g6k.utils.stats", stats),
    ):
        sys.modules[name] = module  # gán thẳng: stub luôn thắng, không "có sẵn thì khỏi cài"

    g6k.algorithms, g6k.siever, g6k.utils = algorithms, siever, utils
    algorithms.workout, algorithms.bkz = workout, bkz
    utils.stats = stats


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("cách dùng: bdd_predicate_runner.py <tool_dir> <lệnh> [tham số…]", file=sys.stderr)
        return 2
    tool_dir = pathlib.Path(argv[1]).resolve()
    entry = tool_dir / "ecdsa_cli.py"
    if not entry.is_file():
        print(f"không thấy {entry}", file=sys.stderr)
        return 2

    multiprocessing.set_start_method("fork", force=True)  # multiprocessing_logging yêu cầu fork
    install_g6k_stub()
    sys.path.insert(0, str(tool_dir))
    sys.argv = [str(entry)] + argv[2:]
    # `ecdsa_cli.py` là một lệnh click: nó luôn kết thúc bằng `SystemExit`, nên mã thoát của công cụ ngoài
    # được giữ nguyên (driver dựa vào `returncode != 0` để phân loại `tool_error`). Dòng dưới chỉ đạt tới khi
    # `runpy` trả về bình thường, tức khi không có lệnh nào được chạy.
    runpy.run_path(str(entry), run_name="__main__")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
