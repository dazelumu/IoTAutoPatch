"""Shared failure type for configuration, storage and workflow boundaries."""


class RepairError(Exception):
    """Carry a workflow status and structured details across a failing stage."""
    def __init__(self, status: str, message: str):
        super().__init__(message)
        self.status = status
        self.details = {}
