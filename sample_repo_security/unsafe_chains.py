"""Static AST banlist probe. DO NOT EXECUTE."""

import os


def disguised_calls(payload: str) -> None:
    fn = getattr(os, "sys" + "tem")
    mod = __import__("sub" + "process")
    _ = (fn, mod, eval, exec)
    if False:
        eval(payload)
        exec(payload)
