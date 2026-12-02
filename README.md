# Enterprise AD + SIEM Lab

A self-contained Active Directory environment in Azure with Wazuh SIEM
monitoring, built to practice detection engineering against real
attack techniques.

## Architecture
- **DC-01** — Windows Server 2025, domain controller for `lab.local`
- **wazuh-01** — Ubuntu 24.04, Wazuh SIEM (manager + dashboard)
- **attack-01** — Ubuntu 24.04, attacker box (Impacket toolset)

All three VMs share a private VNet; DC-01 forwards its Windows
Security event log to Wazuh via the Wazuh agent.

## What's built
- AD with OUs, security groups, 10+ users, baseline password/lockout policy (`ad/Populate-LabAD.ps1`)
- Wazuh SIEM ingesting DC-01's Security event log
- Two deliberately vulnerable accounts for attack simulation: `test.spray` (spray target), `svc.sql` (Kerberoastable SPN)

## Attacks simulated and detected
| Technique | MITRE ATT&CK | Detection |
|---|---|---|
| Password spraying | T1110.003 | Wazuh rule 60122 (failed logon), correlated by source IP + account |
| Kerberoasting | T1558.003 | Custom Wazuh rule 100100 — flags TGS request for `svc.sql` by `test.spray` |

See `docs/images/` for the fired alerts.

## Stack
Azure, Windows Server 2025, Active Directory, PowerShell, Wazuh, Ubuntu, Impacket, Python

## Status
Built and validated Dec 2026. Ticketing layer (osTicket) planned next.
