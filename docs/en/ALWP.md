# AntiLimitRU Wire Protocol (ALWP) v1 — draft

**Status:** framing, version list and replay window are implemented. Hello, HelloAck, Ping, Pong, Data and Close work over TCP + TLS; Auth is done by TLS, so Auth/AuthAck are unused. Do not use for real traffic.

## Packet (big-endian)
| Offset | Size | Field |
|--|--|--|
| 0 | 4 | Magic `ALWP` |
| 4 | 1 | Version = 1 |
| 5 | 1 | Message type |
| 6 | 2 | Flags, must be 0 |
| 8 | 8 | Session ID, 0 until assigned |
| 16 | 8 | Sequence number |
| 24 | 2 | Payload length, max 16384 |
| 26 | n | Payload |
| 26+n | 16 | Authentication tag |

## Types
1 Hello, 2 HelloAck, 3 Auth, 4 AuthAck, 5 Data, 6 Ping, 7 Pong, 8 KeyUpdate, 9 Close, 10 Error.

## Validation
Reject bad magic, unsupported version, unknown type, non-zero flags, oversize payload. On a stream transport any such error closes the connection; no resynchronisation. Short input means "read more".

## Session (planned)
Hello → HelloAck → Auth → AuthAck → Data / Ping / Pong / KeyUpdate → Close.
Hello payload: count (1..16) followed by version bytes. The server picks the highest common one. Error payload: u16 code (1 malformed, 2 version, 3 auth, 4 state, 5 internal).

The header version is 1 for Hello. Version negotiation must later be bound into the authenticated handshake to prevent downgrade.

## Security layer (used by the TCP transport)
`alru-security` builds TLS 1.3 configurations (`rustls`, aws-lc-rs, hybrid post-quantum key exchange preferred) with mutual authentication against a private CA, ALPN `alwp/1`.
ALWP runs **inside** TLS, so the 16-byte tag must be all zero and is ignored; TLS provides encryption, integrity, replay protection and key updates.
Limitations: no certificate revocation; keys are held in memory only, storage is not implemented; TLS does not hide that a connection exists.
