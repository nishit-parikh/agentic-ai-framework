# note-16: CVE-2026-4116 on mon-02

- Host: mon-02
- Service: Zabbix 7.0
- Severity: high
- Status: closed
- Reported: 2026-08-20

## Summary

An agent item key with shell characters runs a command on the monitored host.

## Action taken

Remote commands disabled on every agent; server upgraded.
