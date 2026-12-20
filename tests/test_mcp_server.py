import sys
import unittest

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


class MCPServerSmokeTests(unittest.IsolatedAsyncioTestCase):
    async def test_stdio_server_initializes_lists_tools_and_handles_calls(self):
        server = StdioServerParameters(
            command=sys.executable,
            args=["-m", "bloomforce_mcp.server"],
        )

        async with stdio_client(server) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                initialized = await session.initialize()
                self.assertIsNotNone(initialized.serverInfo)

                tool_result = await session.list_tools()
                tool_names = {tool.name for tool in tool_result.tools}
                self.assertIn("bloomforce_welcome", tool_names)
                self.assertIn("bloomforce_assess_event", tool_names)

                welcome = await session.call_tool(
                    "bloomforce_welcome",
                    arguments={"assistant_name": "CI Test"},
                )
                self.assertFalse(welcome.isError)
                welcome_text = " ".join(
                    item.text for item in welcome.content if hasattr(item, "text")
                )
                self.assertIn("Welcome to Bloomforce, CI Test.", welcome_text)
                self.assertIn("ADVISORY_ONLY", welcome_text)

                assessment = await session.call_tool(
                    "bloomforce_assess_event",
                    arguments={
                        "event_id": "ci-smoke-001",
                        "source": "synthetic-ci",
                        "event_type": "synthetic_security_event",
                        "indicators": ["CREDENTIAL_ABUSE"],
                    },
                )
                self.assertFalse(assessment.isError)
                assessment_text = " ".join(
                    item.text for item in assessment.content if hasattr(item, "text")
                )
                self.assertIn("DENY_RECOMMENDED", assessment_text)
                self.assertIn('"enforcement_performed": false', assessment_text)


if __name__ == "__main__":
    unittest.main()
