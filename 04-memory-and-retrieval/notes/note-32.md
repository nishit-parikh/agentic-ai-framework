# note-32: CVE-2026-4132 on artifact-01

- Host: artifact-01
- Service: Nexus Repository 3.75
- Severity: critical
- Status: closed
- Reported: 2026-09-14

## Summary

An anonymous user can upload a package to a proxy repository, and builds then download it.

## Action taken

Anonymous access removed; uploaded packages compared with upstream checksums.
