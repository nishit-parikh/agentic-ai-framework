# note-24: CVE-2026-4124 on nas-02

- Host: nas-02
- Service: TrueNAS 25.04
- Severity: medium
- Status: mitigated
- Reported: 2026-08-05

## Summary

The snapshot browser follows a symbolic link out of the dataset.

## Action taken

Snapshot browsing turned off for shares; a fix is expected in the next release.
