# note-08: CVE-2026-4108 on ci-02

- Host: ci-02
- Service: Jenkins 2.479
- Severity: critical
- Status: closed
- Reported: 2026-10-05

## Summary

A pipeline step can read the credentials of other jobs through the shared workspace.

## Action taken

Credentials rotated, workspace isolation enabled, the plugin removed.
