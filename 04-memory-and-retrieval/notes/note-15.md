# note-15: CVE-2026-4115 on proxy-01

- Host: proxy-01
- Service: Squid 6.12
- Severity: medium
- Status: open
- Reported: 2026-08-29

## Summary

A response with an oversized header crashes the worker, which restarts and drops every open connection.

## Action taken

Header size capped at the load balancer; the upgrade has no date yet.
