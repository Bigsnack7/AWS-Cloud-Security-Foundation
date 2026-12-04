from collections.abc import Callable
from typing import Any

READONLY_PREFIXES = ("Get", "List", "Describe")
DOCUMENTED_EXCEPTIONS = frozenset({"GenerateCredentialReport"})


class ReadOnlyAWSError(RuntimeError):
    pass


class ReadOnlyAWSClient:
    """Allowlist wrapper that prevents mutation calls from scanner code."""

    def __init__(self, client: Any, service: str):
        self._client = client
        self._service = service

    @staticmethod
    def _operation_allowed(operation: str) -> bool:
        operation_name = "".join(part.capitalize() for part in operation.split("_"))
        if operation_name in DOCUMENTED_EXCEPTIONS:
            return True
        return operation_name.startswith(READONLY_PREFIXES)

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        if operation == "get_paginator":
            return self._get_paginator
        if not self._operation_allowed(operation):
            raise ReadOnlyAWSError(
                f"Mutation or unsupported AWS operation blocked: {self._service}.{operation}"
            )
        return getattr(self._client, operation)

    def _get_paginator(self, operation: str) -> Any:
        if not operation.startswith(("describe_", "list_", "get_")):
            raise ReadOnlyAWSError(
                f"Mutation or unsupported AWS paginator blocked: {self._service}.{operation}"
            )
        operation_name = "".join(part.capitalize() for part in operation.split("_"))
        if not self._operation_allowed(operation_name):
            raise ReadOnlyAWSError(
                f"Mutation or unsupported AWS paginator blocked: {self._service}.{operation}"
            )
        return getattr(self._client, "get_paginator")(operation)
