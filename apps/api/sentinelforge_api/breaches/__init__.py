"""Breach corpus ingestion for SentinelForge.

Streaming, defensive local corpus importers: never execute SQL, never log or
return cleartext passwords, and only persist keyed-hash digests to the database.
"""
