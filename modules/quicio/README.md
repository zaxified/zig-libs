# quicio

QUIC over UDP sockets: `Group(App)` runs `quic.Endpoint` on threads of its own and asks an App, a value of the caller's
for each worker, when something happens at a connection. `group.zig` lists what an App declares.

**Status:** new, in work. **Model:** quinn's `Endpoint` and quic-go's `Transport`, behaviour only.

Linux only. An App has no deadlines of its own yet.

Provenance: written from the documentation of the system calls and RFC 9000; no third-party source ported.
