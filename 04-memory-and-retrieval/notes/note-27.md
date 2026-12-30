# note-27: CVE-2026-4127 on scada-gw-01

- Host: scada-gw-01
- Service: Mosquitto 2.0
- Severity: critical
- Status: open
- Reported: 2026-10-05

## Summary

The broker accepts a client without a certificate when the certificate request times out.

## Action taken

Broker moved behind the plant firewall; the fix needs a production stop that is not yet approved.
