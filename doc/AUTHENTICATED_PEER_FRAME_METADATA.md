# Authenticated peer identity on virtual-network frames

## Purpose

ElseMesh needs `worldd` to identify a visitor's ZeroTier node from the authenticated ZeroTier transport that carried the visitor's TCP connection. The identity must be supplied by ZeroTier's cryptographic peer authentication. An IP address, MAC address, or NodeID sent by the application is not sufficient.

The repository owner maintains the libzt fork used by ElseMesh, so the callback and socket APIs described here can be changed together with their implementation. Do not treat the current libzt API as an immutable compatibility constraint.

## Existing receive path

For unfragmented wire packets, `Node::processWirePacket()` calls `Switch::onRemotePacket()`. After `IncomingPacket::tryDecode()` authenticates the packet, the packet's source address is available. The frame handlers in `IncomingPacket.cpp` also receive the authenticated `Peer`; for example, `_doFRAME()` and `_doEXT_FRAME()` pass frames onward through `PacketMultiplexer::putFrame()`.

`PacketMultiplexer` retains the Ethernet and network fields while queueing a frame, then calls `Node::putFrame()`. The virtual-network-frame callback now carries the authenticated-origin NodeID and the packet's observed ZeroTier hop count. `_doFRAME()`, `_doEXT_FRAME()`, and multicast delivery pass the authenticated `Peer` address and the decoded packet hop count; local injection paths pass a zero NodeID. `libzt` can preserve both fields as it feeds the Ethernet frame into LWIP through `zts_lwip_eth_rx()` and `tcpip_input()`.

The authenticated source NodeID from `processWirePacket()` is the origin of the decoded ZeroTier packet; the `remoteIpAddr` is only the observed transport endpoint and may be a relay. Keep these as distinct fields. This packet-level result is not associated with an individual accepted TCP socket, so a listener-wide or source-IP lookup can still associate the wrong peer when several peers share an address.

## Current implementation

The packet path is implemented in this fork. `Node::processWirePacket()` receives the authenticated source address and observed hop count from `Switch::onRemotePacket()`. `Node::recordPeerPort()` keys its IP/ZeroTier-address and endpoint rows with that authenticated source, so different peers sharing one transport endpoint remain separate. `statsJson()` exposes both IP/ZeroTier-address pairs and endpoint pairs; `zerotier-cli stats` keeps its existing IP/ZeroTier-address view and consumes that authenticated association rather than rebuilding it from the peer-path table.

The libzt fork carries the two fields in each received LWIP pbuf. Its TCP passive-open extension callback copies the metadata from the packet that creates the child PCB onto that connection. `zts_getpeerinfo()` reads the connection-scoped value from an accepted TCP socket; it returns a zero NodeID when the connection has no authenticated ZeroTier origin. `worldd` calls this API in `newAcceptedZTConn()` and binds an identity only when it gets a nonzero, valid 40-bit NodeID. It does not infer a visitor from the source IP, MAC, or browser request.

The `port-statistics` example compares raw IP/UDP-source-port counts with authenticated NodeID/endpoint pairs. The libzt `selftest-c` server path calls `zts_getpeerinfo()` after IPv4 and IPv6 accepts and asserts that a remote overlay peer has a nonzero authenticated NodeID. The target compiles. That live server/client mode has not yet been run against a separate ZeroTier node, so runtime attribution, same-IP concurrent peers, local-host unknown identity, and direct-versus-relayed paths remain verification cases.

## Required propagation

1. At each authenticated virtual-network frame delivery, take the NodeID from the authenticated `Peer` that passed packet authentication and network policy checks. Do not derive it from source MAC/IP fields.
2. Carry that NodeID with the frame through `PacketMultiplexer`'s queued record. Frames without an authenticated remote peer (local TAP frames and other local injection paths) carry an explicit unknown value.
3. Deliver the metadata to libzt through the virtual-network-frame callback's authenticated-origin NodeID argument. Preserve zero as the explicit unknown state; do not fall back to IP or MAC matching.
4. Carry the metadata on the received LWIP packet, then copy it onto the TCP PCB created while processing that packet's SYN. A per-packet field is needed because different peers can concurrently reach the same virtual interface and address.
5. Store the identity and observed hop count with the accepted connection, not the listening socket. Expose a libzt socket query such as `zts_getpeerinfo()` that returns the authenticated ZeroTier NodeID and observed hop count for that accepted socket; a zero NodeID means no authenticated ZeroTier origin is available.
6. In `worldd`, bind the returned NodeID to the player only when this query reports authenticated identity. A browser-supplied NodeID remains untrusted.

The libzt fork enables LWIP TCP PCB extension arguments for this connection-scoped identity. The packet-to-PCB handoff uses metadata carried by the actual ingress packet and a packet-aware TCP passive-open extension callback. The existing passive-open callback signature remains unchanged. A global “last peer” value or tuple lookup is unsafe under concurrency and address sharing. Ensure all PCB destruction and failed passive-open paths release metadata correctly.

## Relay metadata

Authenticated peer identity and transport route are separate facts. The authenticated NodeID identifies the ZeroTier peer that originated the protected packet. The UDP endpoint seen by this node may identify a relay or other transport hop. Do not label an endpoint as the peer's public address solely because the packet authenticates as that peer.

The packet's ZeroTier hop field is explicitly mutable in transit and is excluded from packet authentication so relays can increment it. A zero value is the protocol's normal direct-path observation; a non-zero value indicates the packet was marked as relayed. This supports diagnostics and route classification, but it is not cryptographic proof: a relay or sender can modify that field. Keep the authenticated origin NodeID as the identity proof, label hop counts as observed route metadata, and never use them to grant or deny identity-based access. The observed UDP endpoint remains a separate transport endpoint and may be a relay.

## `zerotier-cli stats`

Keep the existing IP/ZeroTier-address pair views. Key each pair with the authenticated origin NodeID from packet decoding and the observed IP endpoint; the ZeroTier address must be the real packet origin, even when the observed endpoint belongs to a relay. A single observed endpoint can therefore have multiple rows, one for each authenticated origin. `zerotier-cli stats` already uses the authenticated source returned by packet decoding for these pairs; libzt statistics should consume the same origin field and must not reconstruct NodeID by matching the endpoint against the peer path table. Both can also report direct/relayed packet counts from the observed mutable hop field, clearly labeled as route observations rather than proof. This avoids duplicate and conflicting endpoint-to-NodeID inference while preserving each tool's own counter view.

## Verification cases

- A remote peer's authenticated NodeID reaches its accepted TCP socket.
- Two ZeroTier peers using the same source IP remain distinguishable by NodeID.
- A plain host TCP connection returns no authenticated ZeroTier NodeID.
- Forged source MAC/IP values do not change the reported NodeID.
- Local TAP-originated and injected frames do not acquire a remote identity.
- Concurrent SYNs from different NodeIDs retain their own metadata.
- Failed handshakes, dropped frames, retransmissions, and socket/PCB closure do not leak or reuse identity metadata.
- Direct and relayed transport, when available, preserve the origin NodeID; zero/non-zero hop fields are reported as observed route hints and are never treated as identity proof.
