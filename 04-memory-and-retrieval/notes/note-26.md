# note-26: CVE-2026-4126 on jump-01

- Host: jump-01
- Service: OpenSSH 9.9
- Severity: medium
- Status: closed
- Reported: 2026-08-22

## Summary

A timing difference in public key authentication shows whether an account exists.

## Action taken

Login attempts rate limited at the firewall; update installed.
