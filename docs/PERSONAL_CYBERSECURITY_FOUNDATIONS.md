# Personal Cybersecurity Foundations
## A beginner's learning path aligned with Bloomforce Shields

### Scope

This document introduces practical defenses for everyday users. It is educational guidance, not a penetration-testing manual, a professional security assessment, or a guarantee of protection. Recommendations should be adapted to the person's devices, threat model, accessibility needs, and budget.

## 1. Start with what matters most

For most people, the first priority is not buying a VPN. It is protecting the accounts that can unlock everything else.

Suggested order:

1. Primary email account.
2. Password manager account.
3. Financial accounts.
4. Mobile carrier account and phone number recovery.
5. Cloud storage and photo accounts.
6. Social media and shopping accounts.
7. Other accounts based on sensitivity.

For each important account:
- Use a unique password.
- Enable MFA, preferably phishing-resistant options where available.
- Check recovery email addresses and phone numbers.
- Review active sessions and signed-in devices.
- Remove old third-party app access.
- Save recovery codes securely.

## 2. Password managers

A password manager creates and stores unique passwords so people do not need to memorize each one. Choose a reputable manager with strong account protection, secure recovery options, and support for the devices you use. Protect the manager account with a strong unique master password and MFA. Understand how emergency access and recovery work before relying on it.

Do not store the only copy of recovery information inside the account it is meant to recover.

## 3. Multifactor authentication

MFA means using more than one type of proof to sign in. Options vary in resistance to phishing and account takeover.

A practical preference order:
- Passkeys or FIDO2 security keys where supported.
- Authenticator apps or other app-based approval methods.
- SMS or email codes when stronger methods are unavailable.

MFA is not a reason to share a code with anyone. Legitimate support staff should not ask you to read them a one-time login code.

## 4. Updates and device protection

- Turn on automatic security updates for operating systems, browsers, and applications.
- Use a screen lock with a strong PIN or passcode.
- Enable full-device encryption where available; modern phones generally enable it by default when a passcode is set.
- Install software from official stores or verified vendor sources.
- Remove unused apps and browser extensions.
- Review app permissions periodically.
- Enable built-in security protections.
- Back up important files and test restoration.

## 5. Phishing and social engineering

Attackers often target people rather than software. They may impersonate banks, delivery companies, employers, relatives, government agencies, or technical support.

Defensive habits:
- Slow down when a message creates urgency or fear.
- Do not use the link or phone number in a suspicious message.
- Contact the organization through a known official website or number.
- Verify unusual money requests with the person using a second channel.
- Never share passwords, MFA codes, recovery codes, or remote-access permissions with unsolicited contacts.
- Report and delete suspected phishing according to the service's reporting process.

## 6. Browsers, VPNs, and Tor

### Browser basics

A browser is the application used to access websites. It may store history, cookies, cached files, passwords, and site permissions. Websites may also use cookies, tracking scripts, IP addresses, and browser/device characteristics to recognize activity.

Practical steps:
- Keep the browser updated.
- Use only extensions you genuinely need and trust.
- Review location, camera, microphone, notification, and pop-up permissions.
- Limit third-party cookies and tracking using available browser controls.
- Use separate browser profiles for distinct activities when useful.
- Do not assume private/incognito mode makes browsing anonymous.

### VPN basics

A VPN creates an encrypted tunnel between your device or application and a VPN server. Your local network and internet provider generally see the VPN connection rather than the destination details inside it. Websites generally see the VPN server's IP address.

A VPN changes who can observe parts of your connection; it does not eliminate trust. The VPN provider may be able to observe connection metadata and, depending on encryption and configuration, other information. HTTPS protects the content of most modern website connections between the browser and website. A VPN does not prevent phishing, malware, tracking through logged-in accounts, or identity exposure you voluntarily provide.

### Opera's built-in VPN

Opera's official help describes its free VPN as a browser feature. It protects traffic within Opera, not every application on the device. Opera VPN Pro is a separate device-wide offering. Product features, settings, and terms can change; consult current vendor documentation and privacy statements before teaching specific claims.

### Tor Browser

Tor Browser routes browsing through the Tor network using multiple relays. It is designed to reduce the ability of a local observer to identify visited sites and of websites to see the user's ordinary IP address. It also aims to reduce browser fingerprinting.

Use the official Tor Browser downloaded from the Tor Project. Do not install random Tor-related extensions or casually configure a different browser to use Tor. Do not assume Tor makes a user anonymous if they sign into personal accounts, reveal identifying details, or use unsafe downloads. Keep Tor Browser at its default settings unless you understand the consequences of changing them.

## 7. Backups and recovery

A backup is a separate copy of information that can be restored after loss, theft, device failure, or ransomware.

A useful pattern is the 3-2-1 rule:
- Keep three copies of important data.
- Use two different types of storage.
- Keep one copy offsite or otherwise separated.

For ransomware resilience, ensure at least one backup is offline or not continuously writable from the device being backed up. Encrypt backups containing sensitive information. Test restoring a file; an untested backup may not be useful.

## 8. Privacy and data minimization

The simplest way to protect information is often not to give it away unnecessarily.

- Share less personal information in public profiles.
- Limit location sharing to the people and apps that need it.
- Review social media audience and discoverability settings.
- Avoid unnecessary account creation.
- Use email aliases where practical.
- Review data broker opt-out options in your jurisdiction.
- Delete accounts you no longer use when appropriate.
- Check privacy policies and data retention settings before sharing sensitive records.

## 9. AI and connected agents

Treat AI outputs, documents, links, and agent-provided instructions as untrusted until verified. An AI tool can be useful and still be wrong, manipulated, or granted excessive access.

- Do not paste passwords, recovery codes, private keys, or sensitive personal records into general AI chats.
- Review what files and accounts a connected tool can access.
- Grant the minimum permissions needed for a specific task.
- Require human review for sending messages, spending money, changing security settings, or deleting data.
- Revoke integrations when no longer needed.
- Verify consequential claims independently.

## 10. Bloomforce implementation

**BLOOM:** permit limited, transparent, reversible cooperation after appropriate verification.

**SOUP:** deny unauthorized capability, isolate suspicious material, inspect it as inert data, preserve useful evidence, and dispose of it safely.

The principles are not themselves technical controls. Their value depends on enforcement through real permissions, device protections, isolation, independent verification, auditability, and human oversight.

## 11. A monthly 15-minute review

- Check operating system and browser updates.
- Review primary email account activity and recovery options.
- Review active sessions on important accounts.
- Check MFA is still enabled.
- Remove unused apps, extensions, and third-party integrations.
- Confirm backups completed and test one restore periodically.
- Review suspicious account alerts.

## 12. Incident response: first moves

If an account may be compromised:
1. Use a trusted device and network if possible.
2. Secure the primary email account first if it is affected or could reset other accounts.
3. Change compromised passwords to unique ones.
4. Revoke unknown sessions and connected applications.
5. Re-enable or strengthen MFA and check recovery settings.
6. Contact the financial institution or relevant service through official channels if money or sensitive data is at risk.
7. Preserve relevant messages, timestamps, and transaction records.
8. If malware is suspected, stop using the affected device for sensitive logins and seek trusted technical help before changing evidence or reinstalling.

If there is immediate personal safety risk, prioritize physical safety and specialist support over device troubleshooting.

## Sources

- CISA Secure Our World: https://www.cisa.gov/secure-our-world
- NIST SP 800-63-4 Digital Identity Guidelines: https://pages.nist.gov/800-63-4/
- Tor Project Support: https://support.torproject.org/
- Opera Help: https://help.opera.com/en/latest/features/

*Review technical guidance and product-specific claims before reuse. Last reviewed: 2026-12-17.*
