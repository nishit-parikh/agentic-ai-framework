# note-12: CVE-2026-4112 on cache-05

- Host: cache-05
- Service: Memcached 1.6
- Severity: medium
- Status: closed
- Reported: 2026-09-04

## Summary

The service answers on the public interface, so anyone can read cached session data.

## Action taken

Listener bound to the internal address; firewall rule added.
