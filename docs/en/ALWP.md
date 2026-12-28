# AntiLimitRU Wire Protocol (ALWP) v1 — release candidate

The key words MUST and MUST NOT are requirements. Integers are big-endian.

## 1. Layering
ALWP runs inside TLS 1.3 with mutual authentication against the deployment's private CA, ALPN `alwp/1`, over TCP. TLS provides authentication, encryption, integrity, replay protection, ordering and key updates. ALWP MUST NOT be used without such a layer. A client MUST verify the node's certificate name.

## 2. Packet
| Offset | Size | Field |
|--|--|--|
| 0 | 4 | Magic `ALWP` |
| 4 | 1 | Version = 1 |
| 5 | 1 | Type |
| 6 | 2 | Flags, MUST be 0 |
| 8 | 8 | Session ID |
| 16 | 8 | Sequence number |
| 24 | 2 | Payload length |
| 26 | n | Payload |

## 3. Messages
| Type | Name | Sent by | Payload |
|--|--|--|--|
| 1 | Hello | client | count (1–16), then that many version bytes; 2–17 bytes |
| 2 | HelloAck | node | 1 byte: selected version |
| 3 | Data | both | 0–16384 bytes |
| 4 | Ping | both | 0–64 bytes |
| 5 | Pong | both | 0–64 bytes, copy of the Ping payload |
| 6 | Close | client, node | empty |
| 7 | Error | both | 2 bytes: error code |

## 4. Session
1. After TLS, the client sends Hello with session ID 0.
2. The node picks the highest common version and answers HelloAck with a non-zero session ID. Every later packet carries this ID.
3. Either side sends Data and Ping. A Ping MUST be answered with Pong. An unsolicited Pong is ignored.
4. Close ends the session; the sender then closes TLS.

Each direction numbers its packets 0, 1, 2 … and the receiver MUST reject any other value.

## 5. Modes
The mode is chosen by node configuration, not negotiated. **Echo:** Data is returned unchanged. **Tunnel:** each Data payload is one IPv4 packet, MTU 1400. Node 10.77.0.1, client 10.77.0.2. The node drops packets whose source is not the client address, the client drops packets not addressed to it. Dropping is not a protocol error.

## 6. Errors
| Code | Meaning |
|--|--|
| 1 | Malformed: bad magic, unknown type, flags, length or Hello |
| 2 | Version: unsupported header version or no common version |
| 3 | State: wrong type for the state, session ID or sequence number |
| 4 | Internal (reserved) |

On a violation the receiver SHOULD send Error, then MUST close. It MUST NOT answer an Error with an Error. There is no resynchronisation. Sending Error is best effort.

## 7. Timeouts
Connect, TLS handshake, HelloAck and write: 10 s. Silence after the handshake: 60 s, then close. A tunnel client sends Ping every 20 s. Reconnection opens a new TLS connection and session.

## 8. Test vectors (hex, spaces added)
- Hello offering v1: `414c5750 01 01 0000 0000000000000000 0000000000000000 0002 0101`
- HelloAck, session 1: `414c5750 01 02 0000 0000000000000001 0000000000000000 0001 01`
- First client Ping, session 1: `414c5750 01 04 0000 0000000000000001 0000000000000001 0000`

## 9. Limitations
No certificate revocation. The node does not limit data rate. TLS does not hide the connection, its sizes or timing. No independent security audit has been done.
