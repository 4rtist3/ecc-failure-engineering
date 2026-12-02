"""Solver-side client for the interactive Track D oracle.

The oracle runs in the trusted broker (lab.common.oracle_runner). The solver subprocess
reaches it only through two inherited pipe fds named in the environment, and receives only
accept/reject — never the scalar or the shared point.
"""

import json
import os


class OracleBudgetExceeded(Exception):
    """The broker refused a query because the query or time budget was spent."""


class OracleChannel:
    def __init__(self) -> None:
        self._req = os.fdopen(int(os.environ["LAB_ORACLE_REQ_FD"]), "w", buffering=1)
        self._resp = os.fdopen(int(os.environ["LAB_ORACLE_RESP_FD"]), "r", buffering=1)

    def query(self, P, guess: int) -> bool:
        point = None if P is None else [str(P[0]), str(P[1])]
        self._req.write(json.dumps({"point": point, "guess": str(guess)}) + "\n")
        self._req.flush()
        line = self._resp.readline()
        if not line:
            raise OracleBudgetExceeded("oracle closed the channel")
        reply = json.loads(line)
        if reply.get("error"):
            raise OracleBudgetExceeded(reply["error"])
        return bool(reply["accept"])
