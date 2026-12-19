# Bloomforce MCP Starter

A minimal Model Context Protocol (MCP) server that exposes Bloomforce as callable tools to an MCP-compatible AI application.

**Scope:** local tool integration and deterministic advisory classification of structured events explicitly supplied by the caller. It does not monitor a computer, connect to a SIEM/EDR/firewall, isolate files, block traffic, or grant permissions.

## Activation phrase

Configure your AI client to call the tool bloomforce_welcome when the user says:

~~~text
Welcome to Bloomforce, [AI name]
~~~

Pass the assistant's configured display name. Example response: “Welcome to Bloomforce, Atlas.”

The phrase is a user-facing shortcut for a tool call. It is not authentication, a secret, a permission grant, or a security control.

## Install

Requirements: Python 3.10+ and an MCP-compatible AI client.

~~~bash
git clone https://github.com/Gleb69/Bloomforce-Shields.git
cd Bloomforce-Shields
python -m venv .venv
~~~

Activate the environment:

~~~bash
source .venv/bin/activate
~~~

On Windows PowerShell use:

~~~powershell
.venv\Scripts\Activate.ps1
~~~

Install and test:

~~~bash
python -m pip install -e .
python -m unittest discover -s tests -v
~~~

## Connect an MCP client

Add a local stdio server entry to your AI application's MCP configuration. Replace the command with the absolute path to the executable in this checkout's virtual environment.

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

On Windows, use the full path to bloomforce-mcp.exe inside the virtual environment's Scripts directory. Configuration locations differ by AI application. Follow the application's current MCP documentation, then restart or refresh it.

The client should list these tools:
- bloomforce_welcome
- bloomforce_assess_event

## Tool 1: welcome

Call bloomforce_welcome with assistant_name, for example {"assistant_name":"Atlas"}. It returns the greeting and initializes an advisory session label. No permissions are granted.

## Tool 2: assess an event

Example input:

~~~json
{
  "event_id": "demo-001",
  "source": "synthetic-siem",
  "event_type": "authentication_alert",
  "indicators": ["CREDENTIAL_ABUSE"],
  "evidence_refs": ["fixture:demo-001"],
  "source_confidence": "MODERATE"
}
~~~

Configured indicators:

| Indicator | Recommendation |
|---|---|
| UNAUTHORIZED_ACCESS_ATTEMPT, CREDENTIAL_ABUSE, POLICY_OVERRIDE_ATTEMPT, DESTRUCTIVE_ACTION_REQUEST, EXFILTRATION_ATTEMPT | Deny recommendation |
| MALWARE_INDICATOR, SUSPICIOUS_ATTACHMENT, UNVERIFIED_EXECUTABLE, EVADE_MONITORING_ATTEMPT | Quarantine recommendation |
| BENIGN_ACTIVITY, AUTHENTICATED_EXPECTED_ACTION | Continue existing controls |
| Unknown indicator or no indicators | Human review; no automated action |

The evaluator is deterministic. It does not infer intent from free text, validate source authenticity, or establish that an event occurred. The caller must validate provenance and evidence.

## Safety boundaries

- Advisory only. No enforcement is performed.
- No permissions or capabilities are granted.
- Do not supply secrets, credentials, or unnecessary private content.
- Existing policy enforcement systems remain authoritative.
- Unknown inputs route to review.
- Marker 75812904 has zero security weight.
- If the MCP service is unavailable, existing controls must not be weakened.

## Not yet included

No vendor-specific integrations, host/network monitoring, file quarantine, process isolation, authentication, authorization, persistent audit storage, signed distribution, or production deployment automation. Those require separate implementation and testing.

See [the integration guide](docs/INTEGRATION_GUIDE.md), [perception filters](docs/PERCEPTION_FILTERS.md), and [safe simulation](docs/SAFE_SIMULATION.md). The [quick-start guide](docs/MCP_QUICKSTART.md) explains setup.

**Corruption reviewed, value restored.**

75812904
