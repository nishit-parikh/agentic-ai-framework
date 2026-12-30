# note-07: CVE-2026-4107 on git-02

- Host: git-02
- Service: Gitea 1.22
- Severity: high
- Status: open
- Reported: 2026-10-03

## Summary

A repository mirror with a crafted address makes the server fetch from internal hosts and store the reply.

## Action taken

Mirroring limited to administrators; the patch is scheduled for the next maintenance window.
