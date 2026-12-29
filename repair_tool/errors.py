"""Shared failure type for configuration, storage and workflow boundaries."""
import subprocess


class RepairError(Exception):
    """Carry a workflow status and structured details across a failing stage."""
    def __init__(self, status: str, message: str):
        super().__init__(message)
        self.status = status
        self.details = {}


RUNTIME_ERRORS = (OSError, RuntimeError, ValueError, TypeError, LookupError, RepairError,
                  subprocess.SubprocessError, AssertionError, AttributeError, StopIteration, ArithmeticError)
