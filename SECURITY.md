# Security policy

## Reporting a vulnerability

Please do not report security problems in public issues, discussions or pull
requests.

Use GitHub's private vulnerability reporting instead: open the **Security**
tab of this repository and choose **Report a vulnerability**. The report is
visible only to the maintainer.

A useful report contains:

- the affected version (shown on the sign-in page and under Settings),
- what an attacker needs (no account, an ordinary account, an administrator
  account, network position),
- the steps to reproduce the problem and what happens,
- if you have one, a suggestion for a fix.

Please give the maintainer a reasonable time to provide a corrected version
before you publish details. This is a volunteer project without a guaranteed
response time; reports are nevertheless read and answered as soon as possible.

## Supported versions

Security fixes are made for the latest released version only. They are
published as a new version; older versions do not receive separate updates.
The container image of the latest release is rebuilt regularly so that
updates of the base image are included.

## Scope

In scope is the code in this repository and the published container image.
Problems in PowerDNS, in an identity provider, in a reverse proxy or in other
software that Zoneforge is connected to should be reported to the respective
project.
