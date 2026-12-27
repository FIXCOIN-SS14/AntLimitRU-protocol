# Architecture
`core`: protocol (framing), security, transport, routing, monitor, core (sessions). `server`: node, control. `clients`: desktop (Tauri), android (VpnService), ios (Network Extension).
`alru-protocol` does no I/O. The control plane is never on the data path; clients keep the last valid configuration.
