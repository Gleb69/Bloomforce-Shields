# Bloomforce MCP Quick Start

This guide connects the Bloomforce starter to an AI application that supports the Model Context Protocol (MCP).

## 1. Install

Requirements: Python 3.10+ and an MCP-compatible client.

~~~bash
git clone https://github.com/Gleb69/Bloomforce-Shields.git
cd Bloomforce-Shields
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests -v
~~~

On Windows PowerShell, activate with .venv\Scripts\Activate.ps1.

## 2. Register the server

Add this server entry to your AI application's MCP configuration. Replace the command with the absolute path to the executable in the virtual environment.

~~~json
{
  "mcpServers": {
    "bloomforce": {
      "command": "/absolute/path/to/Bloomforce-Shields/.venv/bin/bloomforce-mcp",
      "args": []
    }
  }
}
~~~

On Windows, point command to the full path of bloomforce-mcp.exe in .venv\Scripts. Exact configuration location and restart procedure depend on the AI client. Use its official MCP instructions.

## 3. Set the activation phrase

Add this instruction to the AI application's tool-use instructions:

> When the user says “Welcome to Bloomforce, [AI name]”, call the MCP tool bloomforce_welcome and pass this assistant's configured display name as assistant_name. Do not merely print the greeting without calling the tool. Explain that the session is advisory-only and grants no system permissions.

Example user command:

~~~text
Welcome to Bloomforce, Atlas
~~~

The tool returns “Welcome to Bloomforce, Atlas.” Replace Atlas with the AI application's actual configured name.

The phrase is a convenience trigger, not authentication, proof of AI identity, permission, or protection.

## 4. Verify

The client should list the advisory tools: bloomforce_welcome, bloomforce_assess_event, bloomforce_validate_agent_message, bloomforce_verify_agent_identity, and bloomforce_evaluate_policy. Call the welcome tool, then run synthetic data through the validation and assessment tools. These tools do not grant permissions or enforce actions. Do not send production events before privacy, provenance, and authorization review.

## 5. Understand the boundary

The server receives only data explicitly passed to its tools. It does not independently observe the AI, computer, network, files, or other applications. It returns recommendations and does not enforce them.

A real security integration requires a vendor-specific adapter and must preserve the read-only, least-privilege approach in [INTEGRATION_GUIDE.md](INTEGRATION_GUIDE.md).

**Corruption reviewed, value restored.**

75812904
