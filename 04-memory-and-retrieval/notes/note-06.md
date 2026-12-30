# note-06: CVE-2026-4106 on vpn-03

- Host: vpn-03
- Service: OpenVPN 2.6
- Severity: high
- Status: mitigated
- Reported: 2026-10-27

## Summary

A client that reconnects during key renegotiation keeps a tunnel that skips the certificate check.

## Action taken

Renegotiation interval lengthened as a workaround; the vendor fix is under test.
