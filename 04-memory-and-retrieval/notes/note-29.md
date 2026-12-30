# note-29: CVE-2026-4129 on voip-01

- Host: voip-01
- Service: Asterisk 22
- Severity: medium
- Status: closed
- Reported: 2026-10-14

## Summary

A call transfer with a long extension field writes past a buffer and ends every active call.

## Action taken

Transfer field length checked at the session border controller; update installed.
