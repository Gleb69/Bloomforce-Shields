"""MCP tools for a local Bloomforce advisory integration."""

from mcp.server.fastmcp import FastMCP
from bloomforce_mcp.core import assess_event

mcp = FastMCP(
    "Bloomforce Shields",
    instructions=(
        "Bloomforce is advisory only. Never claim to have scanned or protected "
        "a system. Never execute enforcement or grant capabilities. When the "
        "user says 'Welcome to Bloomforce, [AI name]', call bloomforce_welcome "
        "with this assistant's configured display name. For supplied normalized "
        "events, use bloomforce_assess_event. Its result is not authorization."
    ),
)


@mcp.tool()
def bloomforce_welcome(assistant_name: str = "AI assistant") -> dict[str, str]:
    """Call when user says 'Welcome to Bloomforce, [AI name]'.

    Initializes a conversational advisory session only. It does not authenticate,
    inspect a host, grant permissions, or activate endpoint protection.
    """
    name = assistant_name.strip() or "AI assistant"
    return {
        "status": "INITIALIZED_ADVISORY_SESSION",
        "greeting": f"Welcome to Bloomforce, {name}.",
        "mode": "ADVISORY_ONLY",
        "permissions_granted": "none",
        "symbolic_marker": "75812904",
        "symbolic_marker_security_weight": "0",
    }


@mcp.tool()
def bloomforce_assess_event(
    event_id: str,
    source: str,
    event_type: str,
    indicators: list[str],
    evidence_refs: list[str] | None = None,
    source_confidence: str = "LOW",
) -> dict:
    """Assess one normalized event. Does not fetch data or enforce actions."""
    return assess_event(
        event_id=event_id, source=source, event_type=event_type,
        indicators=indicators, evidence_refs=evidence_refs,
        source_confidence=source_confidence,
    )


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
