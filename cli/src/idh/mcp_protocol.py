"""Protocol versions actually implemented by the CLI's MCP adapters."""

SUPPORTED_PROTOCOLS = ("2024-11-05", "2025-03-26", "2025-06-18")


def protocol_version(requested: object) -> str:
    return requested if isinstance(requested, str) and requested in SUPPORTED_PROTOCOLS else SUPPORTED_PROTOCOLS[-1]
