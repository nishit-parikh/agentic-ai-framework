# note-10: CVE-2026-4110 on dns-02

- Host: dns-02
- Service: Unbound 1.21
- Severity: medium
- Status: closed
- Reported: 2026-08-26

## Summary

A reply with a long chain of aliases makes the resolver use all its memory.

## Action taken

Alias chain limit set; resolver updated.
