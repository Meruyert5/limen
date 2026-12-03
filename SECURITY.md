# Security policy

## Reporting

Report a vulnerability through GitHub's private security advisory flow on this repository. Do not open a public issue for a security problem.

## Scope

This is a portfolio lab. It has no production service, no credentials, and no customer data. In scope:

- a parser or normalizer bug that changes an event's meaning, timestamp, or id;
- a schema or validator bug that lets an invalid handoff pass;
- a workbench script or template that introduces a third-party request, a script injection, or a privacy leak;
- a capture or derived artifact that contains personal data, credentials, or material that should not be redistributed.

## Out of scope

- The behaviour of the malware in the public captures.
- The accuracy of the source datasets.
- Production detection efficacy.
- The security of Docker Desktop, Zeek, Suricata, GitHub Pages, or the user's browser.

## Data rules

- Do not submit real logs, credentials, personal data, or customer traffic.
- Do not submit a raw PCAP without a clear redistribution licence.
- Do not add a third-party script to the workbench.
- Do not weaken the Content-Security-Policy, the no-third-party rule, or the schema validation to make a test pass.

## Supported versions

The current `main` branch is the supported version. There are no long-term support branches for this lab.
