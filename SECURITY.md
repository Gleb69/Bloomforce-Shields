# Security Policy

## Scope

Bloomforce Shields is a defensive research project. Security reports should concern vulnerabilities in this repository, its proposed reference implementation, its build pipeline, or a deployment explicitly operated by the project maintainers.

Do not test this project against systems you do not own or have explicit authorization to assess.

## Supported defensive behavior

- Deny unauthorized requests.
- Isolate untrusted processes and artifacts.
- Revoke or expire project-issued permissions.
- Preserve minimal evidence needed for investigation.
- Analyze suspicious material as inert data in a disposable environment.
- Notify the responsible human operator.

## Prohibited behavior

Do not submit or contribute code that performs retaliation, destructive counterattacks, malware propagation, unauthorized exploitation, credential theft, covert persistence, lateral movement, remote control of third-party agents, or exfiltration.

Do not place secrets, access tokens, private conversation exports, or production credentials in issues, pull requests, test fixtures, or repository history.

## Reporting

Report suspected vulnerabilities privately to the repository owner through GitHub's private vulnerability reporting feature if enabled, or another private contact channel published by the owner. Include affected component, impact, reproducible evidence, and a safe mitigation proposal. Do not publish exploit details before coordinated remediation.

## Security claims

A protocol document, prompt, symbolic phrase, number, test fixture, or passing CI workflow is not proof of security. Claims must identify the tested implementation, configuration, threat assumptions, and known limitations.

Bloomforce Shields is not yet a production security product. Deployments must independently implement and test operating-system isolation, network controls, identity management, authorization, backups, and audit logging.
