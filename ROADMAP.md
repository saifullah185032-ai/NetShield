# Roadmap

NetShield 1.0.1 covers discovery, vulnerability analysis, comparison, reporting and the host Agent. Next steps, in rough order:

## Near term
- Dedicated installer tests on CI
- EF Core baseline migration, retiring the stop-gap schema upgrader
- Code signing in the build
- Optional, local-first AI explanation of findings (never changes a score)

## Agent
- Individual missing Windows patches
- Accounts, password policy and BitLocker checks
- UDP port owners and traffic monitoring
- Excel and PDF reports

## Later, only if needed
- Web-application checks through OWASP ZAP (passive first)
- Greenbone as an external provider, run as a separate service
- Allow-listed, read-only validation checks

## Known limits
- Traffic capture can be cancelled only at the end of its window.
- Phones that rotate their private MAC address still look like new devices.
- WPS detection and rogue access-point detection need monitor-mode capture and are not implemented.
