# Security policy

## Report a vulnerability

Email security@printerms.com, in English or Hungarian. Do not report a vulnerability in a public issue.

Include what you can of the following:

- The agent version, from `printerms-agent --version`, and the operating system.
- The steps that reproduce the problem.
- What an attacker could do with it.

Leave out live secrets, such as a device token or SNMP credentials. The same address takes reports about the PrinterMS service, and [security.txt](https://www.printerms.com/.well-known/security.txt) names it too.

## What happens next

- PrinterMS acknowledges your report within 5 working days.
- PrinterMS keeps you informed until the issue is fixed.
- PrinterMS asks you to keep the details private until the fixed release is published, and for no longer than 90 days after your report.
- Within 14 days of the fixed release, PrinterMS publishes a security advisory in this repository. The advisory credits you unless you ask PrinterMS not to.

There is no paid bug bounty.

## Supported versions

Only the latest minor release line receives fixes. To get a fix, update the agent to the latest release. Agents receive it as a signed update, according to their [update mode](https://docs.printerms.com/agent/en/operations/update-modes/).

## Safe harbour

PrinterMS takes no legal action against security research done in good faith. Research is in good faith when it meets all of these conditions:

- You test only agents and PrinterMS accounts that you own or have permission to test.
- You do not access, change or delete other people's data.
- You do not disrupt the PrinterMS service or anyone's network.
- You report what you find as this policy describes.
