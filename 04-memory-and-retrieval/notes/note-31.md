# note-31: CVE-2026-4131 on build-03

- Host: build-03
- Service: GitLab Runner 17.6
- Severity: high
- Status: mitigated
- Reported: 2026-09-25

## Summary

A job from a fork can read the cache that a protected branch wrote.

## Action taken

Cache separated by branch protection; runner upgrade planned.
