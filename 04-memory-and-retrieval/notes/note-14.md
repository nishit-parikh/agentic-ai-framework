# note-14: CVE-2026-4114 on auth-02

- Host: auth-02
- Service: Keycloak 26.0
- Severity: critical
- Status: closed
- Reported: 2026-08-11

## Summary

A password reset link stays valid after the password has been changed.

## Action taken

Outstanding reset links revoked; patched release installed.
