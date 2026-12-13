# Authenticated peer identity on virtual-network frames

## Purpose

ElseMesh needs `worldd` to identify a visitor's ZeroTier node from the authenticated ZeroTier transport that carried the visitor's TCP connection. The identity must be supplied by ZeroTier's cryptographic peer authentication. An IP address, MAC address, or NodeID sent by the application is not sufficient.

The repository owner maintains the libzt fork used by ElseMesh, so the callback and socket APIs described here can be changed together with their implementation. Do not treat the current libzt API as an immutable compatibility constraint.

## Existing receive path

For unfragmented wire packets, `Node::processWirePacket()` calls `Switch::onRemotePacket()`. After `IncomingPacket::tryDecode()` authenticates the packet, the packet's source address is available. The frame handlers in `IncomingPacket.cpp` also receive the authenticated `Peer`; for example, `_doFRAME()` and `_doEXT_FRAME()` pass frames onward through `PacketMultiplexer::putFrame()`.

`PacketMultiplexer` currently retains the Ethernet and network fields while queueing a frame, then calls `Node::putFrame()`. `Node::putFrame()` invokes the virtual-network-frame callback. That callback currently has no authenticated peer field, so the identity is dropped before libzt receives the frame. `libzt` then feeds the Ethernet frame into LWIP through `zts_lwip_eth_rx()` and `tcpip_input()`.

The authenticated source NodeID from `processWirePacket()` is the origin of the decoded ZeroTier packet; the `remoteIpAddr` is only the observed transport endpoint and may be a relay. Keep these as distinct fields. This packet-level result is not associated with an individual accepted TCP socket, so a listener-wide or source-IP lookup can still associate the wrong peer when several peers share an address.

## Required propagation

1. At each authenticated virtual-network frame delivery, take the NodeID from the authenticated `Peer` that passed packet authentication and network policy checks. Do not derive it from source MAC/IP fields.
2. Carry that NodeID with the frame through `PacketMultiplexer`'s queued record. Frames without an authenticated remote peer (local TAP frames and other local injection paths) carry an explicit unknown value.
3. Deliver the metadata to libzt through a frame callback/API extension. Preserve an explicit unknown state; do not fall back to IP or MAC matching.
4. Carry the metadata on the received LWIP packet, then copy it onto the TCP PCB created while processing that packet's SYN. A per-packet field is needed because different peers can concurrently reach the same virtual interface and address.
5. Store the identity with the accepted connection, not the listening socket. Expose a libzt socket query that returns the authenticated ZeroTier NodeID for that accepted socket or an explicit no-identity result for ordinary/non-ZeroTier connections.
6. In `worldd`, bind the returned NodeID to the player only when this query reports authenticated identity. A browser-supplied NodeID remains untrusted.

The fork already enables LWIP TCP PCB extension arguments. A connection-scoped PCB extension is a candidate for storing the NodeID. The packet-to-PCB handoff should use metadata carried by the actual ingress packet and the TCP passive-open path; a global “last peer” value or tuple lookup is unsafe under concurrency and address sharing. Ensure all PCB destruction and failed passive-open paths release metadata correctly.

## Relay metadata

Authenticated peer identity and transport route are separate facts. The authenticated NodeID identifies the ZeroTier peer that originated the protected packet. The UDP endpoint seen by this node may identify a relay or other transport hop. Do not label an endpoint as the peer's public address solely because the packet authenticates as that peer.

If callers need to distinguish direct delivery from relayed delivery, propagate route/hop metadata separately from NodeID and define its semantics at the packet authentication boundary. Never weaken or replace the authenticated identity with route inference. Existing port-source statistics should continue to label the NodeID as authenticated and describe the observed endpoint as a transport endpoint.

## `zerotier-cli stats`

Keep the existing IP/ZeroTier-address pair views. Key each pair with the authenticated origin NodeID from the packet capture and the observed IP endpoint; the ZeroTier address must be the real packet origin, even when the observed endpoint belongs to a relay. Route type is separate metadata. `zerotier-cli stats` and libzt statistics should consume the same canonical authenticated packet record instead of maintaining separate endpoint-to-NodeID association logic. Never choose a NodeID by matching an endpoint against an unauthenticated or ambiguous peer-path table. If route type is exposed, retain an unknown value when the receive path cannot prove it.

## Verification cases

- A remote peer's authenticated NodeID reaches its accepted TCP socket.
- Two ZeroTier peers using the same source IP remain distinguishable by NodeID.
- A plain host TCP connection returns no authenticated ZeroTier NodeID.
- Forged source MAC/IP values do not change the reported NodeID.
- Local TAP-originated and injected frames do not acquire a remote identity.
- Concurrent SYNs from different NodeIDs retain their own metadata.
- Failed handshakes, dropped frames, retransmissions, and socket/PCB closure do not leak or reuse identity metadata.
- Direct and relayed transport, when available, preserve the origin NodeID while route metadata accurately reports the transport path.
