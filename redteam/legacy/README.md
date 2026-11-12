Superseded 12 Nov 2026. These scripts produced the 11 Nov "0 findings, STRONG" report, which is not
reliable: connection errors and unexplained refusals were logged as PASS, the plaintext scan read a
database file that does not exist (sentinel.db instead of relay.db), and the report claimed checks
(TLS 1.3, session TTL, audit chain) the scripts never ran. Kept for the record only. Use ../run.ts.
