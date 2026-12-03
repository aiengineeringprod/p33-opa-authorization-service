"""Domain errors map to the standard envelope: {"error": {"code", "message", "retryable"}, "request_id"}."""


class DomainError(Exception):
    def __init__(self, status: int, code: str, message: str, retryable: bool = False):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.retryable = retryable
