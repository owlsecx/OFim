# OFim — Host File Integrity Monitor
# Builds HMAC-signed baseline snapshots of a filesystem tree (size,
# mode, owner/group, mtime and SHA-256 / SHA-512 / BLAKE2 hashes),
# compares the live tree against a baseline to detect added / removed /
# modified / moved files and metadata changes, applies a suspicious-
# change rule engine, keeps a change-history journal, runs a posture
# audit on a snapshot, and exports TXT / MD / JSON / CSV / SARIF / HTML
# reports. Snapshots are HMAC-signed and tamper-evident. Standard
# library only.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
