# note-40: CVE-2026-4140 on mail-01

- Host: mail-01
- Service: Dovecot 2.4
- Severity: medium
- Status: mitigated
- Reported: 2026-08-20

## Summary

A mail client can read the quota of another mailbox, which shows the size of that mailbox.

## Action taken

Quota plugin disabled for shared namespaces; a fix is expected next month.
