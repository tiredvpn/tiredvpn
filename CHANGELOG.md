# Changelog

All notable changes to TiredVPN are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.11.12] - 2026-12-30

### Fixed

- Android keeps the same VPN interface when a reconnect changes the IPv4 or IPv6 lease. The relay translates the new addresses so apps keep their VPN routes during network changes.

## [1.11.11] - 2026-12-28

### Fixed

- **Client: a stalled IPv6 connect moves to IPv4 after 3 s.** When an IPv6
  address that had passed its probe stopped answering TCP, the client spent up
  to 24 s on it before trying the same server's IPv4. It now switches 3 s after
  the TCP dial starts. Time in a local queue does not count, a connected
  handshake keeps its full budget, and single-family policies are unchanged.

- **Client: SIGTERM stops a TUN client that has not connected yet.** While it
  waited for the network, probed strategies or waited for the server's answer,
  the client took the signal and did nothing with it, so systemd killed it
  after its stop timeout. It now drops the attempt, closes the TUN device and
  exits with status 0. A signal that lands while the State Exhaustion, IMAP or
  SSH transport is setting up can still wait for that transport's own timeout,
  up to 30 s.

## [1.11.10] - 2026-12-26

The fallback tag and relay lease changes planned in the 1.11.9 notes did
not ship in this release. The limitations described there still apply.

### Changed

- **Server: donor CCS table re-measured on 2026-11-29.** All 13 donors were
  probed again from a direct path; every limit and timeout matches the
  2026-08-25 run, so the server's behaviour does not change. The github.com
  family is now measured direct instead of through a temporary route bypass.
  `TestCCSTableIsFresh` passes again; it fails CI again from 2027-02-27.

- **Deps: golang.org/x/crypto 0.58.0 -> 0.59.0, golang.org/x/sys -> 0.62.0.**
  x/crypto 0.59.0 quotes peer-controlled strings in ssh error messages and
  fails `OpenChannel` when the connection is lost.

- **Deps: quic-go 0.64.1 -> 0.65.0, golang.org/x/net -> 0.62.0.**
  quic-go 0.65.0 fixes QUIC v2 key-update labelling, connection-migration
  path handling and DATAGRAM starvation of ACKs; the http3 API break
  (`HTTPStreamer.HTTPStream` now returns `(*Stream, error)`) does not
  affect this project.

### Fixed

- **Client: live tunnel upgrades.** The client now caps the retry delay after
  failed upgrades, checks for data flow on the new tunnel and keeps HTTP
  Polling as a fallback rather than an upgrade target (#155).

- **Server: per-client traffic stats count bytes.** `bytes_up` and `bytes_down`
  showed the client's connection count: the three counters of a client shared
  one integer, no TUN transport counted traffic, and REALITY sessions were not
  attributed to their client at all. Every data path now accounts the client's
  traffic on exits and relays, with one atomic add per packet and no Redis call
  on the data path. `/stats`, `/clients/{id}` and `/metrics` report this
  server's own counts since start. The Redis record holds lifetime totals:
  servers add their deltas atomically, so several servers can share one Redis,
  a deleted client's record is not written back, records from 1.11.8 and
  earlier start over from zero, and the server flushes on shutdown. Proxied
  streams are counted as they go instead of when they close (spliced kTLS
  streams every 1 MiB), and dropped downlink packets are not counted. `last_seen` is when the client was last
  seen and is omitted for a client never seen. See "Traffic statistics" in
  `docs/admin.md`.

### Removed

- **Client: the inert `-pq` / `-pq-server-key` flags.** They built ML-KEM-768
  and ML-DSA-65 key material and stored it on the REALITY strategy, but the
  handshake and data path never read it, so the connection was unchanged. The
  only real post-quantum key exchange is the per-donor X25519MLKEM768 hybrid in
  the outer TLS, under the donor names that genuinely offer it; it has no client
  flag and is untouched. See the post-quantum section in docs/security.md.

## [1.11.9] - 2026-10-28

### Added

- **Server: host tuning advice at startup.** On Linux the server reads the
  kernel and process settings that bound it (socket buffer ceilings on a
  relay, forwarding and conntrack on an exit with `-ip-pool`, congestion
  control, `somaxconn`, `RLIMIT_NOFILE`), compares each with what its own
  configuration asks for, and logs one line per shortfall with the exact fix.
  Measured and required shortfalls are logged at INFO, estimates at DEBUG.
  Buffer advice is held back when the host's TCP memory limit would not fit in
  half of the service's memory limit. The server changes nothing on the host. See "Host
  tuning" in docs/server.md.

- **Client: a tunnel that is up but carries nothing is given up.** The client
  follows the TCP flows it carries. When an application's data in a flow that
  was being answered waits 30 s for anything back, two keepalives confirm it;
  if neither is echoed, the session ends, the server is parked and the client
  moves on. An echo means the tunnel works and the flow's own peer is slow or
  gone, and nothing happens. Aimed at per-flow byte caps and one-way
  blackholes that freeze traffic without breaking the connection - HTTP
  Polling never noticed them. At most three such verdicts in ten minutes.
  Works on the desktop TUN client and on Android.
- **Client: an idle tunnel goes back to the preferred server.** A TUN
  session that fell back to another server during a fault used to stay
  there for as long as it held. Once it has been on the fallback for 5
  minutes, the preferred server is out of its park and nothing has crossed
  the tunnel for 90 s, the client sets up a session there and only then
  drops the old one. The exit changes, and with it the public address and
  usually the tunnel address, so connections inside the tunnel end; 90 s
  of silence keeps a tunnel in use but quiet from being moved. A failed
  try leaves the tunnel where it is, and the next one waits 4-8 minutes -
  except to the other address family of the same server, where a request
  that went unanswered may have displaced the old session: the tunnel then
  reconnects once, that family is parked if nothing at all came back, and
  the next try waits 4-8 minutes too. A relay and the exit behind it count
  as two servers, so a return between them can cut the tunnel once.
  Desktop TUN client only; on Android and macOS the tunnel still goes back
  on its next reconnect.

- **Client: an SNI pool per server.** `[[servers]] sni = ["name", ...]` or
  `-reality-sni name,name` gives an endpoint its own cover names; REALITY,
  Seqovl, HTTP/2 Stego, QUIC, HTTP Polling, WebSocket, Geneva, anti-probe,
  Traffic Morph and State Exhaustion draw from it, one uniformly chosen name
  per connection. Names must be DNS
  host names. Set the same names on the exit with its own `-reality-sni`, so
  that a probe replaying one is mirrored to that site.
  **Clients 1.11.8 and older do not start with a config that has
  `sni = [...]`** ("cannot decode TOML array into ... SNI of type string").
  Hand such configs out only after the clients are updated.
- **Server: `-reality-sni`** adds operator-chosen donor names to the built-in
  list, on the B1 and the legacy unauthenticated paths.
- **Server: `reality_fallback_tag_total`** counts the TLS fallback connections
  the B1 gate let through on a fallback-transport tag.

### Fixed

- **QUIC: the UDP socket is now sized.** quic-go sizes its socket through
  `SetReadBuffer`/`SetWriteBuffer`, and neither QUIC wrapper (Salamander, SNI
  reassembly) forwarded them, so the socket always stayed at the kernel
  default. Both wrappers forward the two calls now; the kernel clamps the
  7 MiB request to `net.core.rmem_max` / `wmem_max`. The old startup warning
  about QUIC buffers is gone.

- **Traffic Morph: Close no longer drops the shaped tail.** A MorphedConn's
  Close returned before the shaper had written what it still held, so the
  last packets of a session were lost silently, it could block on a peer
  that had gone away, and it still accepted a Write after Close and dropped
  it. Close now drains the shaped queue within its deadline, refuses a Write
  once it has started, and reports the bytes it could not send.

- **HTTP Polling and the ICMP tunnel drain and report on Close.** Their Close
  sends what is still queued within a bound, instead of cutting it off or
  blocking on a peer that is gone, and reports the bytes it could not get
  out.

- **Teardown aborts instead of draining.** A user's disconnect, a dead
  session's failover, a forced reconnect and the Android core's disconnect
  no longer wait up to 5 s for a transport to drain its queue into a peer
  that is gone or no longer wanted: they abort it at once, through RTT
  masking and the handshake-replay wrapper as well. A graceful close - the
  old session after a port hop or an upgrade - still sends what it has,
  within a bound.

- **TLS fallback transports can reach their handlers on a `-reality-b1`
  server, with the new `-reality-fallback-tag` (off by default).** HTTP
  Polling, WebSocket padded, Geneva, anti-probe, HTTP/2 Stego, Traffic Morph,
  State Exhaustion and a relay's upstream leg put a tag derived from their
  secret in the ClientHello `session_id`. With the flag on, the B1 gate hands
  a fresh tag to the ordinary TLS path instead of proxying it to the donor
  its SNI names, or to `-reality-cover-domain`; replayed, stale and foreign
  tags still go to the donor. With the flag off, tagged hellos are mirrored
  as in 1.11.8. The flag is off by default because the tag binds neither the
  hello nor the exit: a copied tag opens every exit that shares the secret
  once. Turn it on only with per-client registry secrets. Binding the tag to
  the hello is planned for 1.11.10.
  **Update `-reality-b1` exits and turn the flag on before handing out SNI
  pools** of donor names: otherwise every TLS fallback of those clients is
  proxied to the donor there. Exits without `-reality-b1` are not affected.
  With the flag on, the tag carries the client's clock, as B1 does: a client
  more than `-reality-max-time-diff` off has its fallbacks sent to the donor.
- **Server and client: a weak secret is warned about** (under 16 bytes,
  fewer than 8 distinct characters, a repeating string, a common word, or
  under about 90 bits): the client's own at startup, the server's global
  `-secret` at startup, and with `-reality-fallback-tag` each weak registry
  secret once. One captured fallback-transport tag lets anyone test guesses
  at the secret offline; a secret that passes is not therefore safe.
- **Client: TLS session tickets are kept per server**, so a ticket from one
  exit is never offered to another that shares a cover name.
- **Client: a REALITY tunnel that carries nothing in its first 10 s no
  longer drops.** The client looks at the byte after the server's answer
  and hands that read on to the tunnel; on REALITY it kept the answer's
  10 s deadline, and a tunnel with nothing coming down by then reconnected
  with "server read: timeout".
- **Client: with two failing servers in the pool, the third is reached.**
  Moving off a parked server went to the most preferred one available,
  which was the other failing server once its park had run out; two
  servers swallowing handshakes kept the client between them for minutes.
  A server that failed in the last 10 minutes now goes after one that did
  not.
- **Client: when handshakes are being swallowed, each transport gets its
  share of the reconnect cycle.** A transport whose TCP connect was up kept
  the rest of the cycle, so a censor dropping large ClientHellos cost a
  cycle and its backoff per transport per address, and Geneva, which gets
  through, never came up. After a swallowed handshake on the server, or a
  silence verdict on another one, an attempt gets an even share of what is
  left (about a sixteenth of the cycle at least, drawn around that size,
  equal-priority transports in shuffled order) while other transports wait.
  An attempt whose server has answered, or acknowledged its whole first
  flight, runs on past its share, so a slow but live handshake still
  completes; one whose first flight is not acknowledged in full and not
  answered, as when a censor drops the ClientHello behind an acknowledged
  decoy, is cut.
  Limits: on Linux a path with a round trip above about 350-580 ms, or a
  lossy one with a segment awaiting retransmission when the share runs out,
  is cut before its ACK is back; an attempt runs the whole cycle when its
  server answered the ClientHello and the records after it are dropped, or
  when a server or middlebox speaks first while the ClientHello behind an
  acknowledged decoy is dropped; a first flight that is acknowledged and
  then never answered runs the whole cycle; on macOS and Windows, which
  have no TCP_INFO here, no attempt is cut at its share (Android follows
  the Linux rule).
- **Client: a server address that connects and then resets or never
  answers every session handshake is left.** The transport connect was
  booked a success that cleared the failure before it, and a reset after
  the request was booked as nothing, so the address never collected two
  failures and the tunnel went round on it; a REALITY handshake that
  never answered was not recognised as silence at all, since smux names
  its deadline differently.
- **Server: an IP pool smaller than a /30 is refused at startup.** On a /31
  or /32 the pool handed out addresses outside its network.
- **Server: a lease under a live session is renewed instead of running
  out.** A dynamic lease that ran out while its session was up could go to
  the next client asking, of another credential too. (A shared-secret
  client's reconnect through a relay still takes over the address it asks
  for, by design; see below.)
- **Server: an HTTP/2 Stego TUN session ends once its address is taken over
  on the exit, or once the exit ends a relay's upstream leg.** It went on
  echoing keepalives with no downlink, and its client never reconnected. It
  now ends at the client's first frame 5 s or more after that, or 15 s
  after it if none comes. A client moving its tunnel to the new session is
  unlikely to lose it to the old one's end.
- **Server: a session that got the tunnel address it asked for lets go of
  it when it ends.** The exit kept the request's bytes, a slice of a buffer
  the next frame overwrote, and at the end unregistered some other address
  while the real one stayed served by a dead session until another took it
  over.
- **Server: an HTTP/2 Stego proxied stream with a sparse download no
  longer ends after 60 s.** A client sending nothing up - any SOCKS/HTTP
  proxy client - lost its session to the server's read deadline, on an exit
  directly or on a relay. The server now keeps the session while the
  client's TCP acknowledges new data coming down. The ACKs of TCP keepalive
  probes do not count, so a session with nothing coming down, or whose
  client has hung up, still ends on the deadline.
- **Client: failover to another server in the pool works when a server goes
  silent, swallows handshakes, or kills every session young.** Dead sessions
  and storms park the server with a growing cooldown; a server that accepts
  TCP and answers no handshake gets the same verdict after two or three
  cycles; the first reconnect after a silent session walks the pool.
- **Client: a failing dual-stack server is left whole.** A verdict on one of
  its addresses (silence, swallowed handshakes, a dead or stalled session)
  gets the other address one try; a verdict there too parks the server, for
  longer each time, and the client goes to the next one. It used to go back
  and forth between the two addresses of one server.
- **Client: a transport that dies the same way on two servers in a row is
  set aside.** The route is blamed, not the servers: the transport is set
  aside for 5 minutes on those two servers, and the client tries another one
  on the second server instead of walking the whole pool on a transport that
  works nowhere. A third server is not assumed to share their fate: it pays
  one death of its own before the rule applies there.
- **Client: the tunnel moves back to a better strategy after a fault.** After
  a periodic reprobe finds it working again, the client switches over without
  dropping the tunnel, and keeps the old strategy if the new one fails.
- **Client: back within about 30 s after a fault ends**, instead of after a
  backoff grown to 2 minutes, when the server answered TCP but nothing else.
- **Client: fewer probes and polls on a fixed period.** Reprobes, pool polls,
  upgrade offers and emergency reprobes are spaced by drawn pauses, and no
  reprobe runs while the client is reconnecting.
- **Android: what the client learned about the servers survives the app's
  core restart after a dead connection** - parks, the route verdict, the
  swallowed transports, the storm history - so it does not come straight
  back to the server it just left; Android sessions now feed the storm
  detector. A stop by the user, a restart more than 2 minutes later, and -
  with an app that names its network on `connect` (`network_id`) - a
  restart on another network start from nothing. `network_id` may be a
  string or a number; the carry is stamped with the network its state was
  learned on.
- **Server: an idle HTTP Polling session is no longer dropped after ~6
  minutes** while its client keeps polling, directly or through a relay.
- **Client and relay: an HTTP/2 Stego connection carrying a one-way download
  no longer breaks.** Every 256 KB down the connection returns flow-control
  credit from its read path; that write ran into the deadline the last
  ordinary write had left, failed, and a failed write breaks a TLS
  connection for good. Through a relay, a leg with a steady download and
  nothing going up died within two minutes.
- **Client: a one-way download with nothing going up no longer drops after
  about a minute.** The client sent a keepalive only when the server had been
  silent; a server streaming down never is, and the exit closed the session
  on its read deadline (about 68 s for HTTP/2 Stego, 120 s for Morph and
  Confusion). The desktop client now also sends one when nothing has gone up
  for a while.
- **Relay: the `-upstream` TUN bridge and proxy relays close cleanly and say
  why.** A write that failed on the upstream TLS connection used to be
  followed by close_notify, which the exit read as "bad record MAC". The
  bridge, the raw-tunnel, QUIC and mux relays now log what ended them first
  (the client, the upstream or the target closing, an error, an idle
  timeout).
- **A transport whose session handshake goes unanswered sits out for about
  three minutes.** The transport is set aside on every address of the
  server, another transport connecting there no longer clears it, and no
  upgrade goes back to it meanwhile. That is deliberate: a server that
  swallows handshakes on its best transport used to keep the client
  dialling it. A handshake of that transport answered on any address of the
  server lifts it at once.
- **Relay: a sparse download no longer loses its leg every minute.** A
  client sending nothing up - a push every few seconds, no keepalive of its
  own before 1.11.9 - left the relay's TUN bridge and its proxy relays
  silent toward the exit, which closed the leg after 60 s. The relay now
  keeps the leg fed while its client is alive, which also counts a client
  whose TCP acknowledges new data coming down (not keepalive probes), a
  QUIC client whose connection is
  open and an HTTP Polling client that keeps polling: on QUIC and Polling a
  proxied stream through a relay still died after two minutes. Exits of any
  version accept it.
- **Anti-probe sessions no longer end 2 s after connecting.** The knock
  check left its own read deadline on the connection. An exit's TUN loop
  sets its own, so the tunnel survived there, but a proxied stream - to an
  exit directly as well as through a relay - lost its uplink two seconds
  after the knock.
- **Server: a proxied site that hangs up is passed on at once.** The client,
  directly or through a relay, used to wait up to a minute for the rest of
  an answer that had ended.
- **Two clients behind one address no longer take one tunnel address from
  each other through a relay.** A relay told the exit only its client's IP,
  and two clients behind one NAT - a home router and a phone - share it, so
  the exit leased them one address and they evicted each other about every
  half minute. The relay now also says which of its clients it is
  forwarding. A client with its own credential keeps its address; clients
  sharing the server's global secret hold a lease per session, since
  nothing they send tells them apart. Such a client gets an address from
  the pool on its first session, from a random point of the pool - not the
  one it asked for, so two boxes configured alike get two - and a reconnect
  that asks for the address it holds takes it over, even while the old
  session is still up. A box that came through a 1.11.8 relay gets a new
  address once, and the old lease is not released: it runs out with its
  TTL, or, if it was a requested lease in Redis, stays until deleted by
  hand. Old relays and old exits are unaffected, and keep the old
  behaviour between themselves. Known limits until 1.11.10, which needs
  proof of ownership in the handshake: such a client gets a new address
  after a fresh start or once its lease is gone, a box failing over between
  an exit and a relay in front of it changes address, and two boxes that
  ask for the same address - one holding it, or configured with an address
  the pool gave the other - are not told apart.
- **Server: a client keeps its tunnel address across transports, and
  across networks when it connects straight to the exit.** Leases are keyed
  on the credential, and leases an older server wrote under other keys are
  folded into it. Through a relay the lease key still carries the client's
  address, so a change of network gives it a new tunnel address; to be
  fixed in 1.11.10.

### Changed

- On the wire: when a fault hits every server the same way, the client
  touches both addresses of one server and one other server, then changes
  transport instead of dialling the rest of the pool.
- On the wire: up to two keepalives when a flow stalls, also while a
  download trickles; HTTP Polling leaves a frozen server 32-42 s in; a relay
  whose client is active sends a keepalive to its exit, on a timer of its
  own, once either direction of the leg has been silent for a period drawn
  anew each time between 20 and 45 s; a leg busy both ways gets none; the
  desktop client does the same for its own uplink, on top of its keepalive
  when the server is silent, except on HTTP Polling, whose polls already
  reach the exit. No change to the protocol.
- On the wire: the TLS fallback transports' `session_id` is a keyed tag
  instead of random bytes. Same 32 bytes, different on every connection; the
  rest of the ClientHello is unchanged.
- On the wire: a relay sends its exit a small frame when nothing else has
  gone up for a period drawn anew each time between 20 and 45 s, while its
  client is alive. No change to the protocol.
- On the wire: a relay's own keepalive frame to its exit is now the size of
  the client keepalive it forwards (4 bytes more cover); it was 4 bytes
  shorter, every time. Exits of any version drop the cover as before.
- On the wire: when handshakes are being swallowed, a reconnect cycle tries
  up to sixteen transports against one address instead of one.
- On the wire: an idle desktop TUN client on a fallback server opens one
  session to its preferred server, tries at least 4 minutes apart.

## [1.11.8] - 2026-10-20

### Security

- **Server: three tunnel paths on the TLS port no longer skip authentication.**
  Two entry points could open a tunnel, or a TUN session, without checking the
  client secret: one selected by a dispatch byte, and two legacy HTTP/1 paths
  (a WebSocket upgrade without the auth header and a confusion-v1 trigger).
  No client in the tree uses any of them. The dispatch branch is removed and
  its byte is now treated like any other unassigned byte; the two HTTP paths
  answer exactly as the decoy site answers the same request without the
  trigger. Every remaining caller of the tunnel handlers is pinned by a test.
  Upgrade servers.

### Fixed

- **Confusion transport: a read deadline mid-record no longer kills the
  stream.** A timeout between a record's header and its body lost the bytes
  already read, and the next read failed authentication. Partial records now
  survive the timeout and the read resumes where it stopped (#98).
- **ICMP transport: `Read` honours its read deadline.** The deadline used to be
  forwarded to the ICMP socket, where it never reached `Read`; a caller waiting
  for a timeout waited for the next packet instead (#98).
- **TUN handshake: a flags byte arriving after the grace window fails the
  session instead of corrupting it.** A late flags byte used to be delivered to
  the packet loop as stream data. The session now ends with an error and the
  client reconnects and receives the flags again (#99).

### Changed

- Go dependencies updated (#117). No change on the wire.

## [1.11.7] - 2026-10-19

### Fixed

- **Client: a working tunnel no longer drops when apps send without getting
  replies.** The client skipped its keepalive whenever any packet had gone out
  in the last 9 s. The server sends no keepalive of its own and only echoes the
  client's, so a stream of unanswered outgoing packets (UDP to a dead host,
  retransmits into a blackhole) held every keepalive back, nothing came in, and
  the 30 s read timeout tore the session down. A field client lost its tunnel
  about eleven times a day this way. On a test stand, UDP every 3 s into a
  blackholed prefix killed the session every 30.0 s; packets 15 s apart did it
  too, because the ticker never resets. The keepalive now goes out whenever the
  server has been silent for 9 s, whatever the uplink does. While the server is
  sending, no keepalive is added.
- **Client: the disconnect log line names the cause.** It used to read
  "VPN disconnected" with the error at debug level. It is now a warning with
  the path that saw the loss, its error, the strategy, the session age and how
  long the server had been silent, for example
  `VPN disconnected: server read: timeout (strategy=REALITY Protocol, session=1m30s, last downlink 31s ago)`.

## [1.11.6] - 2026-10-13

### Security

- **HTTP Polling server: memory is bounded before and after authentication.**
  A single peer could exhaust a node's memory through the polling path.
  - Before authentication, the request line and headers are read through a
    16 KiB bounded reader with a 10 s deadline on the first request. A line
    with no newline used to be buffered whole (three 300 MiB lines took a test
    server to 1.9 GB RSS). The request body is no longer allocated from
    `Content-Length` before the token is checked.
  - A session ID shorter than 8 bytes no longer panics the server process.
  - After authentication, each session's downlink is capped at 1 MiB with
    backpressure on the target (SOCKS) or frame drop (TUN). Uplink and unacked
    buffers are capped at 1 MiB each. A large download through polling used to
    grow the server's RSS without limit until the OOM killer ran.
  Responses to unauthenticated peers are byte-for-byte unchanged.

### Added

- **Server: `-polling-max-sessions` (default 100) and
  `-polling-max-sessions-per-client` (default 50, registry clients only).**
  A refused session gets the existing busy response. Idle polling sessions are
  swept after 60 s instead of ~5 minutes. New metrics:
  `tiredvpn_polling_sessions`, `tiredvpn_polling_sessions_ceiling`,
  `tiredvpn_polling_refused_total` and `tiredvpn_polling_tun_dropped_total`
  (Redis mode).

### Fixed

- **QUIC: forced `-strategy quic_salamander` no longer exits on a cold start**,
  after a start with the link down, or after a network change. The UDP gate now
  acts only on a finished probe; local errors such as "network unreachable" and
  host-prohibited replies (firewalld's default) are no longer read as "UDP
  blocked". The QUIC probe and the gate's UDP check probe the port QUIC dials
  and report ICMP refusals.
- **ICMP tunnel works with the server kernel answering pings.** The handshake
  read a single packet and took the kernel's echo of its own request; it now
  waits for an authenticated reply. Data frames go out whole, sized to the path
  MTU, instead of 40-byte pieces that capped the uplink near 2 kbit/s.
- **HTTP Polling: a poll for a session the server no longer has does not reopen
  it.** It used to create a fresh session and write "OK" into the data stream.
  The server now answers once with an over-ceiling frame length (65536), which
  makes desktop clients reconnect within about a second after a server restart.
  Android clients up to 1.11.5 recover through their 30 s read deadline, as they
  did before.
- **TUN relay rejects frames over the protocol ceiling before allocating.** The
  relay used by the Android control socket sized its buffer from the frame
  length, so a length of `0xffffffff` asked for 4 GiB and killed the process.
- Flaky tests in `internal/tls` (padding scan, signature length distribution,
  auth token clock) are fixed; the auth code now reads the clock once per
  verification. Token values and the acceptance window are unchanged.

### Changed

- `-quic-port` is ignored with a warning: it never reached a dial. Both QUIC
  variants dial the port given in `-server`. `admin add` and `admin qr` no
  longer write `quicPort=8443`.
- Plain QUIC is registered with `-quic-sni-frag` or on an explicit
  `-strategy quic`; otherwise only QUIC Salamander is offered. Plain QUIC needs
  a server started with `-quic-sni-reassembly`.
- In auto mode a QUIC dial gives up after 3x the measured RTT (1-5 s) without
  an answer, instead of quic-go's 5 s/10 s default.

## [1.11.5] - 2026-10-03

### Changed

- **Repository hygiene, no protocol change.** Dropped the unused
  `ourFrontCCSObserved` map from the generated donor-profile table and its
  generator — it was carried as a measurement record and never read at runtime.
  Compiled binaries that had been committed under `bin/` are removed from the
  tree and `bin/` is now ignored; build artifacts come from `make build`, not
  version control. Wire format and behaviour are unchanged from 1.11.4.

## [1.11.4] - 2026-09-21

### Fixed

- **Android now requires the authenticated REALITY v2 data layer.** The JNI entry
  point builds `client.Config` as a literal that bypasses the flag set, so
  `REALITYRequireDataV2` stayed at its zero value (false) — the desktop client and
  the server default it to true, leaving Android as the only platform silently
  accepting the malleable v1 data layer. It is now set true in the literal, to
  match the other clients.
- **Android: the `sendCommand` JNI export no longer returns a false-positive.** It
  answered `{"status":"ok"}` to any input, but the Kotlin side dropped the matching
  native method in 1.10.0 (port hopping was removed), so it is a dead export. It now
  returns an explicit error instead of misleading a future caller.

## [1.11.3] - 2026-09-21

### Fixed

- **No more re-pin spam and slow start when the host has no IPv6.** On a host with
  no physical IPv6 route, the server-bypass pinner re-pinned the IPv6 exit
  addresses on every 5-second tick, hit "no physical route", logged two warnings,
  and told no one the family was dead — forever. Startup was also slow because the
  selector entered an IPv6 candidate with no route and only learned it was dead by
  timeout, stalling on one server instead of walking the pool.
  - The bypass pinner is now edge-triggered: the warning and re-pin fire once, on
    the transition into "no physical route", then stay quiet (still re-checking for
    recovery), and report the transition upward.
  - The endpoint selector gained an `unreachable` state (separate from cooldown, it
    does not touch health): failover, `Next`, and the connectivity gate skip
    unreachable candidates, and un-park never revives one.
  - A family-connectivity preflight runs before the strategy scan, so a family with
    no physical route is dropped immediately and the scan only touches reachable
    `(endpoint, family)` pairs. The preflight reads the local route table only — it
    sends no packets.
  This is a client-side change; the wire protocol is unchanged and a 1.11.3 client
  interoperates with 1.11.x servers.

## [1.11.2] - 2026-09-21

### Fixed

- **evasion: the cooldown SNI order was a per-client fingerprint.** REALITY walks
  a donor pool the rotator returned in strict order until the cooldown window was
  exhausted. The pool is already permuted per secret (`derivePool`), so the order
  did not leak across clients, but a single client repeated the same SNI sequence
  every cycle — a weak linkability signal to an on-path observer watching that
  client. The cooldown rotator now picks randomly among the SNIs not in cooldown,
  keeping the no-repeat-within-window invariant. The dial secret still decides
  *which* donors are in the pool; only the order is now random per connection.
  `TestCoverDomainsOnTheWireFollowTheDialSecret` was rewritten to assert the wire
  cover domains are the dial-secret pool as a *set* (and not the construction
  secret's pool), which still proves the per-endpoint secret drives cover
  selection without pinning a sequence.

## [1.11.1] - 2026-09-21

### Fixed

- **pool: the connection pool could exceed `MaxConnections` under load.** `Get`
  read the counter and incremented it as two separate atomics, so concurrent
  callers all passed the check before any of them bumped the count. It now
  reserves the slot with a single atomic add and rolls back if the reservation
  overshoots.
- **pool: the configured idle timeout was ignored.** Both relay loops hardcoded a
  2-minute idle close while the client passed its own value (5m); the passed value
  is now honoured, falling back to 2m only when unset.
- **pool: `PooledRelayLengthPrefixed` desynced frames on a partial read.** A read
  timeout mid-length-prefix dropped the bytes already read and restarted, which
  permanently misaligned every following frame. Partial prefix bytes are now kept
  across the timeout.
- **control: `Message.Serialize` silently truncated payloads over 65535 bytes.**
  The length was written as `uint16`; oversized payloads corrupted the frame. It
  now rejects them instead of emitting a corrupt header.

## [1.11.0] - 2026-09-20

### Compatibility

- **Hard wire break. Clients older than 1.11.0 will not connect and this is
  intentional.** A whole-subsystem audit of the DPI strategies (24 confirmed
  defects) turned up authentication holes, plaintext tunnels, and self-labelling
  markers that can only be removed by changing what goes on the wire. There is no
  transitional "server accepts both formats" mode: for the auth fixes that mode
  would leave the hole open, and for the markers it would keep the fingerprint
  live. An old client meeting a 1.11.0 server now gets a fast, clean refusal
  rather than hanging or silently downgrading. Upgrade servers and clients
  together; ship the Android build before flipping the servers.

### Security

- **Closed the open relay.** `handleProtocolConfusion` handed any host on the
  internet a TCP relay through the exit node, or a full TUN session with an IP
  from the pool, for five bytes of ASCII and no proof of the secret; the reply
  also confirmed "tiredvpn here" to an active prober in one packet. All three
  entry points into the confusion funnel now verify `HMAC(secret, nonce)` before
  any dial or pool allocation and before the first identifying byte of the reply;
  identity is derived from the matched secret, not the client IP.
- **The three camouflages now carry the tunnel encrypted, as the protocols they
  imitate.** `ssh_camouflage` runs a real RFC 4253 transport (curve25519-sha256,
  a signing ssh-ed25519 host key, `SSH_MSG_NEWKEYS`, chacha20-poly1305); its
  KEXINIT matches stock OpenSSH 9.6p1 byte for byte. `imap_camouflage` runs over
  STARTTLS with SASL CRAM-MD5 bound to the TLS exporter, and the login name is no
  longer the first four bytes of the shared secret in the clear. `confusion`
  seals its payload with ChaCha20-Poly1305 behind a keyed marker. User traffic is
  no longer readable on any registered strategy.
- **REALITY server authentication (B1) no longer accepts a signature of
  attacker-chosen length.** The certificate MAC was compared at the length of the
  field under the peer's control, so a zero-length signature passed
  unconditionally. The MAC is now a fixed-width value encoded as a real ECDSA
  signature (length drawn from the key, not the wire).
- **SSH auth tokens are bound to direction and session.** The old symmetric token
  let a MITM reflect the client's token back and pass as the server; it is now
  keyed on the exchange hash with distinct client/server contexts, so reflection
  and replay both fail.

### Detectability

- Removed the product's own names from the wire: ALPN `tiredvpn` is now `h3`; the
  `TIRD` and `QVPN` magic markers are replaced by variable-length keyed markers;
  the `X-Salamander-Version` header and the `TiredVPN/2.0` User-Agent are gone.
- The REALITY dispatch byte is carried inside the encrypted record layer instead
  of as a bare `0x08` after the ServerHello; `requireDataV2` is on by default, so
  the silent downgrade to an unauthenticated stream cipher is closed.
- The anti-probe knock is randomised per connection with a replay window instead
  of being a pure function of the secret; the ClientHello is fragmented at a
  per-connection random size instead of a fixed 200-byte grid; the padding
  extension follows the spoofed profile (kept at or above the 64-byte routing
  floor).
- Cover SNI and `:authority` are drawn per connection from the shared donor pool
  instead of hardcoded Google/jsdelivr hosts chosen by the wall clock; stego pads
  the default tunnel path from `crypto/rand` so record lengths no longer copy the
  inner packet lengths; HTTP polling backs off when idle and reuses the
  connection instead of a 50ms metronome of fresh TLS connections.
- The two SSH-shaped paths (confusion carrier and ssh_camouflage) now present the
  same OpenSSH 9.6p1 banner and are told apart by a keyed marker, so one host no
  longer serves two sshd versions depending on how the client opened.

### Correctness

- The circuit breaker no longer sticks in half-open forever: `Allow` is split
  into a side-effect-free `CanTry` and a slot-taking `BeginHalfOpenAttempt`, and
  half-open times out. Shallow probes feed a separate reachability statistic
  rather than the breaker.
- Geneva packet strategies tamper the duplicate, not the original, so packet-level
  evasion no longer breaks the connection it was meant to carry.
- A stray UDP datagram no longer takes down the QUIC listener; a failed Salamander
  tag drops the datagram and reads the next one.
- Peer-supplied lengths are bounded before allocation (WebSocket-Padded, Morph,
  HTTP polling, IMAP); IPv6 port hopping uses `net.JoinHostPort`; the
  emergency-reprobe channel no longer double-closes; RTT-masking writes are
  serialised; the stego auth token accepts adjacent minute buckets and compares in
  constant time.
- Mesh relay fields are updated under the lock the selector reads them with,
  relay auth is challenge-response instead of shipping the secret in JSON, and the
  `change-me-secret` defaults are gone.
- The reconnect loop no longer parks forever on a false "no network".
  `internetReachable()` dialled `8.8.8.8:53` through the installed TUN routes, so a
  dead tunnel with live routes read as "network up" and the client black-holed
  every CIDR until a manual restart. Now uses default-route detection with
  link-local zones and a real dial after parking.

## [1.10.0] - 2026-08-31

### Added

- **`-tun-routes6`: which IPv6 destinations the tunnel claims.** The 6in4 node
  that motivated `-tun-ipv6-allow` in 1.9.0 lost its IPv6 a second time, to the
  other half of the same feature. `-tun-ipv6-allow` fixed the filter; nothing
  fixed the routing. `dual` installs `::/1` and `8000::/1` into the main table,
  which between them cover every IPv6 address and beat the host's own `::/0` on
  prefix length - metrics never enter that comparison - so four clients on one
  node took its `default dev he6` away and sent every packet out of a tunnel
  with a ULA source address nothing routes back. The interface was up, the
  address was assigned, and every destination was 100% loss.
  IPv4 never had this problem because it has a lever: an absent `-tun-routes`
  installs no route at all, which is what lets an operator put the tunnel's
  default into a table of their own (`ip rule` / `ip route ... table X`) and
  keep `main` for the host. IPv6 had no equivalent, so `dual` was all-or-nothing.
  `-tun-routes6` is that lever. `none` claims no destination: the tunnel still
  negotiates dual-stack and still carries a v6 address, but the main table is
  left alone. A comma-separated prefix list claims exactly those. Unset keeps
  the `::/1` + `8000::/1` full tunnel, so nothing changes for a client that does
  not pass the flag. Also available as `[tun] routes6` in the client TOML, where
  "claim nothing" is written `["none"]` - an empty array and an absent key
  serialize identically and mean opposite things. Requires `-tun-ipv6=dual`;
  under `block` or `off` the tunnel never carries IPv6, and a flag that silently
  does nothing is worse than one that refuses to start.

### Changed

- **Setting `-tun-routes6` disables the blanket IPv6 leak block.** This is a
  behaviour change, and only for clients that pass the new flag: without it the
  block is unchanged. The block rejects every outbound IPv6 packet that is not
  the tunnel's, which is the right fallback exactly while the tunnel claims all
  of IPv6. Once an operator has named the destinations, the rest of IPv6 is
  theirs by construction - there is nothing there to leak, and a blanket reject
  would only cut the host's own connectivity, which is the failure this whole
  change exists to stop. `-tun-ipv6-allow` is unaffected and remains the right
  tool when you want the block with a hole in it.

## [1.9.0] - 2026-08-30

### Added

- **`-tun-ipv6-allow`: exceptions to the IPv6 leak block.** A node holding a
  Hurricane Electric 6in4 tunnel lost its IPv6 entirely when four tiredvpn
  clients came up on it. None of them set `-tun-ipv6`, so the default `dual`
  applied; none of the exits could carry IPv6, so each client fell back to
  blocking; and each block ended in a reject that swallowed everything leaving
  through `he6`. The interface stayed up and kept its address, which is what
  made it read as a routing fault rather than a firewall one. There was no way
  to punch a hole: the allow list existed, but it was computed from the
  client's own server addresses and nothing outside could add to it.
  `-tun-ipv6-allow` takes a comma-separated list of interface names
  (`he6`) and IPv6 prefixes or addresses (`2001:db8:77b::/64`), each of
  which becomes an accept rule ahead of the final reject. An interface that
  does not exist yet is accepted, since a tunnel unit may start after the
  client and nftables matches the name once the device appears; a malformed
  prefix is a startup error, because it cannot become correct later and
  skipping it would leave an operator believing in a hole that was never
  punched. Also available as `[tun] ipv6_allow` in the client TOML, so a unit
  configured entirely from a file can use it.

- **The block now says what it is about to cut on a host that carries IPv6 of
  its own.** At install time the client names any v6 tunnel interface (`sit`,
  `wireguard`, `gre` and friends) that holds a global address and is not
  excepted, with the flag that would spare it. On a host with
  `net.ipv6.conf.all.forwarding=1` it adds what that does and does not mean:
  the chain is hooked at `output`, which only sees locally originated packets,
  so IPv6 the host *forwards* is not touched and a router keeps routing. What
  stops is the router's own outbound IPv6 - DNS, updates, tunnel and
  monitoring traffic. The block still goes in either way; the decision stays
  with the operator.

## [1.8.2] - 2026-08-29

### Fixed

- **The parking decision from 1.8.1 now survives the pre-flight gate.** Same
  Android phone, same LTE, with 1.8.1 installed: the scan did give up on the
  blackholed address after two silent transports, and the endpoint loop did move
  to the next server. Then the gate ran for that server, walked the pool as it
  is meant to, found the blackhole answering its TCP port - which a blackhole
  always does - and treated the completed handshake as evidence of health. It
  cleared the cooldown and pinned the client straight back. Eight connect
  attempts later the log still showed one address and no parking anywhere. A
  successful probe now records latency only: it clears neither the failure
  streak nor the cooldown, which is what its own contract already said about
  not mistaking an open port for a working endpoint. The gate still probes
  parked candidates, because its question is whether the client has a network at
  all, but it no longer moves the client onto one.

- **A silent address is now recognised by the clock rather than by the wording
  of the error.** On the first cycle REALITY reported a plain timeout and the
  scan was abandoned correctly. On every cycle after that the same ten-second
  wait came back as `serverhello read failed: ... use of closed network
  connection` - the deadline fired, something closed the socket, and the text no
  longer contained a word the classifier recognised. The scan read that as the
  address having answered and ran the whole list again. An attempt that burns
  the connect timeout heard nothing whatever its error is called; a refusal or a
  reset comes back in milliseconds.

- **The log can now tell "not parked" from "parked and chosen anyway".** Each
  connect cycle prints the candidate it picked along with which candidates are
  parked and for how long, a failed cycle prints what it did to that candidate's
  health, and the connectivity gate names the address that actually answered
  instead of the one it started the walk from.

## [1.8.1] - 2026-08-29

### Fixed

- **A phone with six servers configured no longer keeps dialling the first
  one.** Reported on an Android phone that lost Wi-Fi and moved to MTS: three and a
  half minutes of logs, sixty connection attempts, all to one address, none to
  the other five in the pool. The address was blackholed - the TCP handshake
  completed and nothing ever came back - so every transport in the scan died on
  its connect timeout, and the endpoint layer never got to record a verdict,
  because the Android service abandons a connect after about twenty-six seconds
  and rebuilds the client. Two things kept it going in circles. Candidate health
  lived in the selector the discarded client owned, so the replacement started
  from the top of the pool with a clean slate and the failure threshold - which
  counts failed cycles of one selector - could never be reached. And one cycle
  cost far more than the service was willing to wait: twenty-one strategies at
  ten seconds each, then the whole list again with RTT masking, including after
  the service had already given up and the context was cancelled.

  Selectors are now scoped to the process and keyed by their configuration, so a
  rebuilt client inherits what its predecessor measured. A scan that gets no
  answer at all from an address - timeouts only, no refusal, no reset, no
  rejected handshake - is abandoned after two transports on Android rather than
  running the list out, and that verdict parks the candidate at once instead of
  waiting for a second cycle that may never finish. An address that answers
  still gets the whole scan, which is the case the scan exists for: a transport
  the DPI recognises and cuts is a fact about the transport, not the server. The
  masked second pass no longer runs against an address that answered nothing, or
  after the caller has walked away.

## [1.8.0] - 2026-08-27

### Changed

- **A server pool may now give every server its own `secret`.** Until now a
  `[[servers]]` list whose entries disagreed on `secret` was a startup error,
  and the reason was an implementation detail rather than the protocol: the key
  was copied into each strategy when the strategy was built, once, so it could
  not follow an endpoint switch. The key is now resolved per candidate and
  travels with the dial, along with everything derived from it - the REALITY
  donor pool and the client identifier the server looks a client up by, both of
  which would otherwise have arrived at the new server derived from the old
  server's key. Pooling servers that belong to different accounts, or that were
  provisioned separately, no longer requires making them share one credential.
  `-secret` / `TIREDVPN_SECRET` becomes the default for entries that name none
  of their own instead of competing with them, so the two can now be combined.
  A single server with `-secret` and no list behaves exactly as before. What
  stays an error is a list where some entries carry a secret, some do not, and
  no default is configured anywhere: that configuration has no key for half its
  servers.

### Fixed

- **Seqovl's packet-level overlap no longer marks its fake segments with the
  wrong key, silently.** Level A (Linux, `-seqovl-packet`, off by default) is one
  NFQUEUE hook for the whole process carrying one marker, derived once when the
  injector starts. With a pool whose endpoints have different secrets it stayed
  on the first endpoint's key, so the marker meant nothing to any other server
  and the fake segments were only discarded by luck of the safe geometry. The
  marker now comes from the endpoint that starts the injector, and a later
  endpoint with a different key gets a warning saying level A cannot follow it
  and that connection rides the level-B decoy alone - which is per connection
  and does follow the key.

## [1.7.1] - 2026-08-27

### Fixed

- **`-listen [::]:<port>` no longer switches the IPv6 listener off.** 1.7.0
  started deriving the v6 address from `-listen`, but refused to derive one
  when `-listen` already named an IPv6 host, on the belief that a second
  socket on that port would collide with the main listener. It does not. The
  main listener runs on `tcp4`, which turns a wildcard host into `0.0.0.0`,
  and Go sets `IPV6_V6ONLY` on every `tcp6` socket, so the two coexist on one
  port - measured directly, and now pinned by a test that opens both. The
  refusal therefore denied IPv6 to exactly the operator who had asked for both
  families by writing `[::]`. A concrete literal such as `[2001:db8::1]:443`
  is still refused, for a different and real reason: `tcp4` cannot bind it at
  all, so the process exits before the IPv6 listener is ever reached, and the
  message now says so.

## [1.7.0] - 2026-08-27

### Fixed

- **The IPv6 listener now follows the `-listen` port instead of always trying
  995.** `-listen-v6` defaulted to the literal `[::]:995`, and `-enable-v6` is
  on by default, so every server told to listen anywhere other than 995 asked
  for IPv6 on a port its operator never named. Where 995 was taken the listener
  simply failed and left a line in the log - three units on one host, on 994,
  996 and 997, all had no IPv6 entry at all while appearing configured for it.
  Where 995 was free the process quietly opened it, adding observable surface
  that only `ss -ltn` would reveal. An empty `-listen-v6` now takes the port
  from `-listen` and binds `[::]` on it: `-listen :443` gives `[::]:443`,
  `-listen 1.2.3.4:994` gives `[::]:994`. The log states the address and that it
  was derived. IPv6 stays off, with the reason logged, when `-listen` already
  names an IPv6 address or has no usable port.
  - **This changes behavior for deployments that relied on the default.** A
    server on a non-995 port used to attempt IPv6 on 995 and will now listen on
    its own port - open that port for IPv6 in the firewall, and drop 995 if it
    was opened only for this. An explicit `-listen-v6` is honored exactly as
    before, including the Helm chart, which sets it.
- **`VPN started on <iface> (IP: ...)` now prints the address the interface
  carries.** It printed the address from the client config, which is the one
  requested at handshake time; by the time the line is reached the exit has
  already assigned an address and the TUN device has been moved to it. On a
  server that hands out addresses from a pool the two differ on every start, and
  the log showed three consecutive lines that contradicted each other. The line
  is what operators read when diagnosing address assignment, and it was once
  read as evidence of two clients sharing one tunnel address - a defect that did
  not exist.
- **The client no longer reports a local proxy it is not running.** `Listening
  on <addr> (SOCKS5/HTTP)` was printed at startup, before any socket was opened
  and before the mode was even chosen, so it appeared in every run that never
  listens: all four benchmark modes, Android control-socket mode, TUN mode with
  an empty `-listen` (a deliberate configuration where another process owns the
  local port), and any run where the listen failed - that last one leaving the
  log asserting both that the proxy listens and that it could not start. The
  claim is now made where the socket is, once, and carries the address the
  listener is bound to rather than the configured string. A proxy switched off
  with an empty `-listen` says so explicitly instead of printing an empty
  address. The same treatment covers the `HTTP proxy on <addr>` line, and proxy
  mode - which had no success line at all and relied on the startup claim - now
  reports its own listeners.
  - **Behavior change in one corner:** proxy mode (no `-tun`) with an empty
    `-listen` now fails at startup with an explanation. It used to reach
    `net.Listen("tcp", "")`, which binds a random port on every interface - an
    unauthenticated proxy reachable from outside, on a port nothing in the log
    named. TUN mode is unaffected: an empty `-listen` there means the local
    proxy is off, which is a supported configuration.

## [1.6.0] - 2026-08-26

### Changed

- **Salamander's UDP framing now carries an 8-byte authenticity tag instead of
  2.** The tag is what tells the receiver a packet was encrypted under the
  secret it is holding, and at two bytes a packet from a foreign secret passed
  the check once every 65536 attempts. That is not a rounding error on a server
  that trials every registered client secret against every unmatched packet: a
  false accept caches the wrong secret for that address and corrupts everything
  written back to it. At eight bytes the odds are 2^-64.
  - **This is a wire-format change for the QUIC/Salamander UDP transport, and
    it is not negotiated.** A client and an exit on different sides of this
    change will not talk to each other at all - the tag never matches, every
    packet is dropped. There is nothing to negotiate against, because the
    transport is not enabled anywhere: no exit runs QUIC-Salamander and no
    client passes `-quic`. A version byte in the header would have bought
    compatibility with zero peers at the price of a fixed-position field in
    every datagram, which is the kind of thing this padding exists to avoid.
  - Datagram sizes on the wire are unchanged for the packet sizes QUIC
    actually sends. The tag lives inside the padded region, so a wider tag eats
    into the random padding rather than the bucket. The exception is payloads
    within six bytes below a bucket boundary (383-388, 783-788, 1183-1188,
    1383-1388 at the `Balanced` level), which move up one bucket.

### Fixed

- **A second dual-stack tunnel on the same machine no longer steals the first
  one's IPv6 routes.** The two IPv6 half-defaults (`::/1`, `8000::/1`) went in
  without a metric, so both tunnels got the kernel default of 1024 - and the
  same destination at the same metric is one routing entry, not two. Bringing up
  a second client (its own `-tun-name`, e.g. `tiredvpn1`) rewrote the first
  client's entry to point at the second interface, and stopping the second
  client deleted it outright. The first tunnel was left holding an IPv6 address
  with no route through it: v6 traffic fell back to the RA-learned default and
  went out unencrypted, past the tunnel, while v4 kept working and hid it.
  Reproduces with two clients up at once on Linux; a single tunnel was never
  affected. The half-defaults now carry a per-interface metric, so both tunnels
  keep their own entries and teardown of one leaves the other alone.
  - **Visible change:** `ip -6 route` now shows the half-defaults at
    `metric 100 + <interface index>` instead of 1024. With two tunnels up, the
    default v6 path belongs to whichever was started first (lower interface
    index, hence lower metric) - deliberately, so a test client started later
    cannot displace the primary tunnel. The base of 100 keeps our routes ahead
    of another VPN's half-default at the kernel default; against the host's own
    `::/0` nothing changes, since a `/1` wins on prefix length regardless of
    metric. IPv4 route metrics are untouched.
- **Breaking for dashboards: four `_seconds` histograms now really are in
  seconds.** `tiredvpn_tls_handshake_duration_seconds`,
  `tiredvpn_local_tls_handshake_duration_seconds`,
  `tiredvpn_local_dns_resolution_duration_seconds` and
  `tiredvpn_local_connect_phases_duration_seconds` were observed with
  `duration.Milliseconds()` against millisecond bucket boundaries (1…5000),
  while their names promised the Prometheus base unit. Every
  `histogram_quantile` over them returned a value 1000x too large. Values are
  now observed in seconds and the boundaries are 0.001…5. Queries and alert
  thresholds written against the old exposition must be divided by 1000, and
  series scraped across the upgrade have a discontinuity at that point.
  `tiredvpn_connection_duration_seconds`,
  `tiredvpn_local_strategy_latency_seconds` and every `_milliseconds` series are
  unchanged.
- **Histogram `le` labels are no longer rounded to whole numbers.** They were
  rendered with `%.0f`, so a histogram with fractional boundaries collapsed onto
  duplicate series and Prometheus kept only the last of them:
  `tiredvpn_protocol_confusion_success_rate` exposed its eleven buckets across
  0.0…1.0 as `le="0"` and `le="1"`. `le` and `_sum` are now printed in shortest
  round-trip form; `+Inf` is unchanged. `_sum` previously carried two decimals,
  which would have quantised the new second-valued means to 10 ms.

## [1.5.1] - 2026-08-26

### Fixed

- **A client with a server list waited on its first server instead of moving to
  the next one.** The pre-flight gate decides between dialling and sitting in a
  wait loop, and it was only ever shown the pinned endpoint's own addresses. So
  an unreachable first server was indistinguishable from a dead network, and the
  client waited it out - seen on a live client with four servers configured,
  four minutes in it had still not dialled the other three, all healthy. The
  gate now sees every address in the pool, which restores the real meaning of
  "no network": not one address answers. Steady state is unchanged - the probe
  stops at the first address that answers, so a healthy endpoint still costs one
  dial.


## [1.5.0] - 2026-08-26

### Changed

- **`-tun-ipv6` now defaults to `dual`.** IPv6 goes into the tunnel by default
  instead of being left to the host, where every application with a working
  IPv6 default route reached the internet outside the VPN and handed out the
  user's real address (issue #55). Against an exit without `-ip-pool-v6` the
  negotiation simply does not succeed and the session stays IPv4-only, exactly
  as before.
  - **Split tunnels change behaviour.** `dual` sends *all* IPv6 into the
    tunnel, including destinations deliberately routed around it on IPv4.
    Clients that route a prefix list rather than a full tunnel should set
    `-tun-ipv6 off` if they want the old split.
  - Deployment order matters: an exit that predates dual-stack answers a
    `0x04` client without a flags byte, which costs a 300 ms grace per connect
    and logs a warning. Upgrade exits and relays before clients.

### Added

- **A pool of servers, with the family fallback folded into it.** A dial target
  is now an (endpoint, family) candidate, so moving from IPv6 to IPv4 and moving
  between servers are the same operation. Servers come from `[[servers]]` in
  TOML, the policy from `[selection]` — `priority` (order as written),
  `latency` (measured, ranking endpoints rather than families so a slow path
  cannot silently override `prefer_v6`), or `weighted` (sticky: reselecting per
  dial would show up as visible flapping between addresses). `-server` still
  works and collapses the list to one entry.
- **The transport family is re-decided at runtime.** It used to be settled once
  per process: an IPv6 path that died an hour into a session kept being dialled
  until a restart, and a client whose IPv4 got blocked never noticed its IPv6
  had come back. A candidate is parked after two failed connect cycles, with an
  exponential cooldown and a dwell window before the preferred one is retried —
  and that retry rides a reconnect that would have happened anyway, so steady
  state adds no dials. Background health-checking across the list is off by
  default: walking every server on a timer is a pattern worth avoiding.

- **`-tun-ipv6 block`, and blocking as the fallback of `dual`.** When the
  tunnel is not carrying IPv6 — the exit declined dual-stack, or `block` was
  asked for outright — outbound IPv6 is rejected for the life of the tunnel, so
  it cannot leave around the VPN. Implemented as a per-interface nftables table
  in the `ip6` family hooked at output, installed and removed with the tunnel
  like the MSS clamp. Loopback, the tunnel itself, link-local (`fe80::/10`),
  multicast (`ff00::/8`) and the VPN server's own IPv6 addresses stay
  reachable; everything else is rejected with ICMPv6 admin-prohibited, so
  applications fall back to IPv4 immediately instead of waiting out a timeout.
  Linux only — on macOS the gap is reported with a warning rather than hidden,
  and on Android filtering belongs to `VpnService`.
### Fixed

- **Clients sharing one secret still shared one tunnel IP, and evicted each
  other every thirty seconds.** 1.3.26 qualified the IP-pool lease with the
  client's address, but only for the identity spelled `global`. REALITY derives
  its identity as an HMAC of the secret and nothing else, so every client on a
  shared secret authenticates as the same `reality:<hex>`; HTTP polling builds
  `polling:global` the same way. Those never matched the check, so the flap the
  earlier fix was written for carried on unnoticed under a different name: one
  node D exit had three addresses on a single `reality:` identity taking
  10.8.2.4 from each other, each eviction landing on a connection that had
  carried traffic a moment earlier, until the client gave up on REALITY and
  fell back to a slower transport. Whether an identity can key a lease is now
  recorded where the identity is derived - registry clients are per-client,
  anything derived from the shared secret is not - instead of being guessed
  from how the string is spelled. An identity nobody classified counts as
  shared, so the next transport to be added fails safe. Registry clients are
  unaffected and keep their address across a change of network.

## [1.4.2] - 2026-08-25

### Fixed

- **The decoy website advertised HTTP/2 and could not speak it, so it did not
  work for any browser.** Every TLS path that can end at the fake nginx site
  offers `h2` in ALPN, but the decoy only ever wrote HTTP/1.1. A client that
  agreed on h2 - which is every browser, and `curl` without `--http1.1` - was
  waiting for a SETTINGS frame and got `HTTP/1.1 200 OK` instead: a protocol
  error where the page should have been. The cover was therefore missing on
  port 443, where it is the whole point, and a site that advertises h2 and then
  does not speak it is a one-request tell. The decoy now reads the negotiated
  ALPN and serves the same page and headers over a real HTTP/2 server when the
  peer chose h2. Dropping h2 from ALPN was not the alternative: every donor we
  imitate advertises it, and the REALITY B1 handshake matches a donor's ALPN as
  part of its fingerprint.

### Security

- **Every REALITY connection of a client reused one ChaCha20 keystream.** The data-layer key *and* nonce were derived from `HKDF(secret, salt=clientPubKey)`, and both inputs were constant for the lifetime of the process: the password is long-lived and the X25519 key pair was generated once in the strategy constructor. Every connection therefore started encrypting from counter zero with the same keystream, so XORing two captured connections cancelled the keystream and left the XOR of two plaintexts - under which sits smux with fixed header fields, i.e. known plaintext in every frame. Recovering traffic did not require the key. The X25519 key pair is now generated per connection, which alone breaks the reuse even against a server that has not been upgraded.
- **REALITY data records are now authenticated and forward-secret (data layer v2).** Records are sealed with ChaCha20-Poly1305 under a key derived from an X25519 exchange between two ephemeral per-connection keys, salted with fresh random values from both sides, with an explicit record counter in the nonce. Previously the tunnel was bare ChaCha20: an active middlebox could flip bits inside it unnoticed, a leaked password decrypted any recorded traffic, and the record body was exactly the plaintext length, unlike a real TLS 1.3 record. Version negotiation rides inside the existing 256-byte padding block as a MAC over per-connection randomness, so the ClientHello and ServerHello are byte-for-byte the same size as before and an unupgraded peer keeps working. Rollout order is exits, then relays, then clients; `-reality-require-data-v2` (server and client) closes the v1 downgrade path once the fleet is upgraded.
- **The server's ServerHello padding was a fixed byte ramp.** 192 bytes of `byte(i*7%256)` went out in every REALITY ServerHello, which is one DPI signature matching every server we run regardless of IP or cover domain. It is now CSPRNG output.

## [1.4.0] - 2026-08-25

### Added
- **IPv6 inside the tunnel (dual-stack).** A client started with `-tun-ipv6 dual`
  negotiates IPv6 tunnel addresses with an exit configured with `-ip-pool-v6`, so
  applications reach IPv6-only destinations through the VPN and stop bypassing it
  over a native IPv6 default route. Off by default.
  - Handshake version `0x04`: the request layout is unchanged, and the exit
    answers with its usual version-dependent response plus a trailing
    `[serverIP6:16][clientIP6:16]` block. Every layout sent to a client below
    `0x04` is byte-identical to 1.3.x.
  - A client's IPv6 address is derived from its IPv4 lease (pool prefix with the
    lease in the low 32 bits), so no second allocator or lease store is involved.
    The pool must be a ULA prefix (`fc00::/7`) leaving at least 32 host bits.
  - NAT66 on the exit, with the uplink interface detected from the IPv6 route.
  - Relays forward the exit-assigned addresses downstream across all transports.
  - Client installs `::/1` + `8000::/1`, which outrank an RA-learned default
    without touching the host's own, and pins a `/128` bypass to its transport
    peer first.
  - New metric `tiredvpn_tunnel_dualstack_sessions_total`.

**Deployment order matters:** upgrade exits and relays before enabling
`-tun-ipv6 dual` on any client. A relay older than this release does not
degrade to IPv4 - it forwards the extension bytes downstream as tunnel traffic
and corrupts the session.

### Fixed
- **Remotely reachable panic in the REALITY handshake parser.** An extension
  declaring more body than the ClientHello carries was sliced without bounds
  checking. Reachable on the unauthenticated anti-probe path, with no recover on
  it, so one crafted packet ended the process.
- Handshake responses are now read to completion for every client version.
  Previously only the 9-byte prefix was guaranteed, so a fragmented extended
  response left its tail in the stream and the packet loop parsed it as a
  frame header - a silent desync of the tunnel.
- Each IP pool gets its own nftables NAT table. Instances sharing a host used one
  table name and replaced it wholesale, so starting one instance silently removed
  the masquerade rules of every other.
- `Run` returns when its listener closes instead of spinning on `Accept` at full
  CPU after shutdown.
- The connectivity gate and the periodic reprobe follow the transport the manager
  actually dials. A client given both `-server` and `-server-v6` probed over IPv6
  while the gate waited on a blocked IPv4 address, and never connected.
- A server bypass route installed by the operator is no longer deleted on
  teardown; only routes we pinned ourselves are removed.
- `parsePort` rejects trailing garbage instead of truncating `"995abc"` to a
  valid port.
- The server warns when a foreign forward chain with policy drop will discard
  client traffic that its own rules accept.


## [1.3.27] - 2026-08-07

### Added

- **`-redis-db` and `-redis-prefix`: several server instances can now share one Redis without sharing a client registry.** The Redis database index and the `tiredvpn:` key prefix were both hardcoded, so any instance pointed at a given Redis saw the same client list, the same secret index and the same IP-pool namespace as every other one. That is the normal layout on a multi-role box — an entry node and two relays on the same host all talk to `127.0.0.1:6379` — and there was no way to keep their registries apart. Both are now configurable per instance (`-redis-db 0..15`, `-redis-prefix`, or `TIREDVPN_REDIS_DB` / `TIREDVPN_REDIS_PREFIX` for systemd `EnvironmentFile` setups; the flag wins over the env var). The prefix now also covers the IP-pool lease keys and the keyspace-notification channel, which previously pinned `__keyspace@0__:tiredvpn:` regardless of configuration, so an instance on its own database no longer misses its own client-change events. A prefix without a trailing `:` gets one appended so keys cannot run together. Defaults are unchanged (db 0, prefix `tiredvpn:`), so existing deployments keep their exact key layout.

## [1.3.26] - 2026-08-04

### Fixed

- **Only native TUN clients were forwarded to the upstream exit; every other transport silently exited at the relay.** A relay (`-upstream` set) forwarded a downstream client to the exit from the native TUN handler alone. The morph, confusion, HTTP/2 stego and HTTP polling handlers each terminated the client on the relay's own shared TUN instead, handing out an address from the relay's pool and NATing the traffic out of the relay's own IP. Nothing reported this: the client saw a healthy tunnel, just with the wrong exit country. It bit exactly when it hurt most - a client that lost its preferred transport and fell back to meek-style polling under pressure quietly stopped using the exit it was configured for. All four transports now open the same upstream TUN tunnel the native path does, answer the client with the address the *exit* assigned, and pump the exit's packets back down through their own framing.

- **Two clients sharing one secret were handed the same tunnel IP and evicted each other in a loop.** Everyone authenticating with the server's global secret ends up as client `"global"`, and `IPPool` leases are sticky per client key — so the second client to connect took over the first one's tunnel IP, the first reconnected and took it back, and the pair flapped once per keepalive interval (~30s) indefinitely. From the client side this looked like an unstable link: `VPN disconnected` every minute or so, then a full strategy rescan that dropped the tunnel onto whatever transport answered first. Multi-hop made it unavoidable: a relay forwards its downstream clients to the exit under its own upstream secret, so every client behind one relay reached the exit as the same `"global"` identity no matter how they authenticated downstream. The lease key for identity-less clients is now qualified with the client's origin, and a relay forwards the downstream client's origin to the exit in a trailer appended after the TUN handshake (exits that predate it parse the fixed fields and ignore the trailer, so mixed-version hops keep working). Named clients (Redis/panel identities) are unaffected and keep their stable IP. A takeover of a connection that was live seconds ago is now logged at WARN instead of INFO, since that is the signature of this collision rather than of a normal reconnect.

## [1.3.25] - 2026-08-03

### Fixed

- **A full-tunnel client wedged permanently after any link flap, dialling its own server through its own tunnel.** The server bypass route (the host route that keeps traffic to the VPN server on the physical link) was only pinned when the route set contained a literal `0.0.0.0/0` — but a full tunnel is commonly configured as the half-default pair `0.0.0.0/1` + `128.0.0.0/1`, which outranks the host's default without replacing it, so the bypass was never installed for that very common setup. Even when it was installed, the route lives on the physical interface: a Wi-Fi reassociation, dock or suspend takes that link down, the kernel drops every route attached to it, and the client's own tunnel routes then swallow traffic to the server. Every reconnect attempt dialled into the dead tunnel, the connectivity checker reported `No TCP connectivity to server` forever, and only a process restart recovered it. The bypass is now pinned whenever the installed routes cover the server IP, resolved from the main table directly (ignoring our own TUN) so it can repair an already-looped state, re-asserted on every reconnect, and watched on a 5s timer for as long as the tunnel lives.

## [1.3.24] - 2026-07-29

### Fixed

- **A single corrupted length prefix in HTTP Polling TUN mode could OOM-kill the process (and any other tiredvpn instance sharing the box) within seconds.** `runPollingTUNMode`'s packet parser treated a length prefix above the 65535-byte IP packet ceiling the same as a genuinely incomplete read: it wrote the buffered data back into the session and retried. But an over-limit prefix means the byte stream is corrupted, not short - the leading 4 bytes never change on retry, so the loop re-parsed the same bogus header forever while every subsequent poll's body kept piling up behind it, unbounded, since it could never be drained. On a censorship-facing relay where DPI is known to tamper with TCP streams, a single mangled prefix was enough to grow one session's buffer from kilobytes to gigabytes in place, and the box (2-3 GB RAM, no swap) went to the OOM killer in under 20 seconds - taking down every other tunnel through the same process. An invalid prefix now closes the session outright instead of being requeued, and `WriteFromClient` gained a 4 MB hard cap as a backstop against the same failure mode elsewhere.

## [1.3.23] - 2026-07-11

### Added

- **New `seqovl` strategy: TCP sequence overlap to desync stateful DPI reassembly.** Adapted from the zapret2 desync toolkit to the tunnel model. The client prepends one or more secret-marked decoy TLS records before the REALITY ClientHello; a censor's stateful reassembler classifies the junk and fails to fingerprint the real first flight, while the server recognises each decoy by an HMAC marker derived from the shared secret (the same one REALITY already uses), drops it, and reads the genuine ClientHello. Level B (app-framing) is cross-platform and works on Android; it registers as strategy `seqovl` (force with `-strategy seqovl`) and leaves the REALITY/Geneva/Morph baseline untouched — a real ClientHello starts its body with `0x01` and is rejected by a fast gate before any HMAC is computed. An experimental Level A performs true packet-level overlap via the existing geneva NFQUEUE injector behind `-seqovl-packet` (Linux + `CAP_NET_ADMIN`, off by default); the aggressive server-side NFQUEUE drop is not yet implemented, so the client uses a safe overlap geometry (fake segment below `rcv_nxt`) that the receiver's kernel discards on its own.

### Fixed

- **Android JNI-triggered connect could hang the app forever with no deadline.** On Android the Go core runs in-process via JNI, and a native call that blocks on I/O with no deadline can wedge the calling thread permanently — JVM-side coroutine cancellation cannot interrupt a blocked native call, so the whole VPN service froze until a force-stop. Two unguarded blocking points sat directly on every REALITY connect: `internal/protect` sent the fd to Android's `VpnService.protect()` over a Unix socket via a bare `net.Dial`/`conn.Read` with no timeout and no context awareness at all, so an unresponsive protect handler blocked forever; and `REALITYStrategy.Connect` wrote the fragmented ClientHello to the raw TCP socket before any deadline was set (only the ServerHello read had one), so a DPI black-hole silently dropping the handshake bytes — the exact scenario REALITY exists to survive — left the write blocked forever too. `protect` calls are now bounded by a 5s timeout (`net.DialTimeout` + `conn.SetDeadline`); REALITY's `Connect` now sets one hard deadline covering the whole handshake (dial through smux setup) and spawns a watcher goroutine that force-closes the TCP connection on `ctx.Done()` so early cancellation wakes a blocked read/write immediately instead of waiting out the full timeout. The deadline is cleared before the connection is handed off, so the resulting tunnel is not left with a stale short deadline.

- **`-benchmark` probed QUIC Salamander even without `-quic` (#54).** The client's `-quic` flag defaults to off, and the manager gated the plain QUIC strategy behind it correctly — but QUIC Salamander was registered whenever SNI fragmentation was disabled, ignoring `QUICEnabled` entirely. Since the benchmark just probes whatever strategies the manager registered, Salamander leaked into every run as the lone QUIC entry even when the user had not opted into QUIC. Salamander registration now lives inside the same `QUICEnabled` guard as plain QUIC, so no QUIC transport is probed unless `-quic` is passed.

## [1.3.22] - 2026-07-09

### Fixed

- **RPM packages were unsigned, so `dnf` rejected them with "GPG check FAILED" (#53).** The release pipeline signed the YUM repository metadata (`repomd.xml`) but not the individual `.rpm` files, so `gpgcheck=1` and a direct `dnf install ./tiredvpn-*.rpm` failed even though the public key was already published. nfpm now signs each RPM with the release GPG key during the package job, embedding the RSA and PGP signature headers that `dnf` verifies against the existing repository key. The `.deb` path is unchanged: APT already trusts the signed `Release` file.

## [1.3.21] - 2026-07-09

### Fixed

- **Relay OOM-killed under reconnect storms from a leaked upstream connection.** A relay node's per-stream `relay()` signalled EOF to the upstream by type-asserting the target to `*net.TCPConn` and calling `CloseWrite`. On the multi-hop path the target is an HTTP/2-stego connection to the upstream exit, which is not a `*net.TCPConn`, so the assertion always failed and no EOF was ever sent. When a downstream client abandoned its stream — routine during a reconnect storm — the upload copy returned but the download copy stayed parked in the upstream framer's `ReadFrame` forever, so `handleStream` never reached its `defer targetConn.Close()`. Every abandoned stream leaked a full upstream connection with its TLS state, framer goroutines and buffers; under a storm this ballooned to gigabytes and the kernel OOM-killed the relay, which dropped every session and fed the storm. `relay()` now force-closes both ends when either copy direction returns, bounding each stream's lifetime. The same code runs on a terminating exit (direct mode), so this also removes the equivalent leak there.

## [1.3.20] - 2026-07-09

### Fixed

- **Fake website (`-fake-root`) hung silently instead of responding (#50).** `handleHTTP1` read the initial request bytes off the socket with `conn.Read` and then passed the raw connection to the fake-site handler, whose own `http.ReadRequest` blocked on the now-drained socket until the keep-alive timeout. A non-tiredvpn HTTPS client completed the TLS handshake and then received zero bytes until it timed out — a hung TLS connection is a stronger active-probe signal than a plain page would be. The consumed request is now replayed to the fake-site handler, the same way the other fake-site call sites already did, so probes get a normal-looking response.
- **Native TUN clients failed with "Shared TUN not initialized" and no hint why (#51).** The shared TUN device is only created when `-ip-pool` is set; an exit node started without it accepted the REALITY handshake and then rejected the client's TUN request per connection with an opaque error. Since the Android client is the one that uses native TUN mode, this looked like an Android-specific bug when it was a missing-flag misconfiguration. The server now warns loudly at boot when TUN mode is unavailable, and the per-connection error points at the missing `-ip-pool`.

### Added

- **`-reality-cover-domain` flag.** `Config.REALITYCoverDomain` was implemented in the REALITY auth path but bound to no CLI flag or TOML key, so unauthorized or misdetected REALITY connections were always dropped rather than proxied to a cover domain. The flag now exposes it. The domain is admin-controlled and never derived from the client-supplied SNI, so the anti-SSRF property of the original code is preserved.

## [1.3.19] - 2026-07-03

### Fixed

- **Android client stuck negotiating against a `-no-quic` server.** The Android JNI entrypoint built its own strategy config by hand instead of reusing the shared config builder, so it silently dropped `AndroidMode`. Without it, the strategy race never deprioritized QUIC, and dead QUIC/QUIC-Salamander attempts (no UDP listener on a `-no-quic` exit node) sorted first and burned the connect budget before the race ever reached a working strategy like REALITY. Android now builds its strategy config the same way the CLI client does.
- **HTTP/2-stego handshake ignoring the caller's timeout.** The stego handshake's server-ack wait used a hardcoded 30s deadline regardless of context, so one non-responding attempt could block the entire strategy race longer than the client's own per-attempt timeout. The wait now honors the caller's context deadline when it's shorter than 30s. Server-side behavior is unchanged.

## [1.3.18] - 2026-07-03

### Fixed

- **Server OOM crash loop driven by orphaned mux dials.** With mux enabled, every call into the strategy manager (notably every proxy CONNECT routed through the connection pool, which deliberately opens one tunnel per request) unconditionally completed a full REALITY handshake before checking whether the shared mux session was still alive. When it was, the manager multiplexed a new stream onto the existing carrier and silently discarded the freshly dialed transport without closing it. That orphaned connection was never written to, so the server classified it as an unfinished handshake and held it pre-auth (goroutine + peek buffer + admission slot) until the probe deadline. Under a busy client the orphans accumulated faster than they were reaped, ballooning server memory until the OOM killer reaped the process — tearing down every tunnel and triggering a reconnect storm. The manager now opens a stream on a live mux session before dialing anything, skipping the throwaway handshake entirely; as a safety net, the session-reuse path also closes any connection it does not adopt. No orphaned pre-auth connections, so a busy mux client no longer drives the exit node into OOM.

## [1.3.17] - 2026-07-01

### Fixed

- **Spurious 502 / connection failure on the proxy path.** Each proxied request opens a fresh tunnel connection (a new connection per request is deliberate — it avoids the TSPU throttle that drops a second stream reused on the same TCP). Occasionally a just-opened connection lost the race against a transient server-side stream teardown and died before the server's acknowledgement byte, surfacing to the user as `No response from server: EOF` and an immediate 502 (or SOCKS failure). The proxy handlers now go through a single dial helper that, on such a transient failure (connect error, write error, or EOF before the ack), transparently retries once with a brand-new connection before giving up. A deliberate server-side rejection (non-zero ack) is still surfaced immediately without a retry, and connections are never reused — the one-TCP-per-request DPI property is preserved.

## [1.3.16] - 2026-06-30

### Fixed

- **Relay memory exhaustion under load (OOM crash loop).** A relay node (`-upstream`) holds a full per-client upstream bridge, and three compounding issues let those bridges pile up in RAM until the OOM killer reaped the process every ~15 seconds on a memory-tight box, tearing down every tunnel through it. (1) Each upstream dial committed 8 MB of socket buffers (4 MB SO_RCVBUF + 4 MB SO_SNDBUF); on a slow upstream leg the send buffer stayed full of undrained data. Bounded to 512 KB (configurable via `RelayUpstreamBufBytes`). (2) The relay→upstream copy had no idle deadline, so a silently-vanished downstream (lost link, half-open connection) left the copy blocked on read forever, pinning an admission slot, the upstream connection and its buffers — `SetReadDeadline` could not reap it because an h2 TUN downstream ignores deadlines. Added an idle watchdog that force-closes a bridge after 90 s with no traffic in either direction; live sessions are kept fresh by the existing 10 s TUN keepalive (configurable via `RelayIdleTimeout`). (3) The 4096 admission limit assumed an exit node's light per-connection cost; a relay now defaults to 256 concurrent connections, and a new `-max-conns` flag overrides the limit for any role.
- **Multi-second freeze recovering from a brief server reset.** When a session was dropped (server EOF/RST), the client's connectivity wait used a fixed 5 s ticker, so even a sub-second server blip quantized into a hard ~5 s stall with the data plane dead the whole time. Recovery now uses fast backoff (250 ms → 2.5 s) instead of a flat 5 s wait, the connectivity check returns as soon as TCP reachability is confirmed instead of blocking on parallel UDP/ICMP probes, and the blocking pre-flight check is skipped on the hot reconnect path (only re-armed after repeated connect failures). Typical recovery from a short reset drops from ~5 s to under 1 s.

## [1.3.15] - 2026-06-29

### Fixed

- **Reconnect storm on long-but-dying sessions.** The storm detector only parked a strategy after a streak of *short* sessions (under 20s). A meek/HTTP-polling tunnel that connects fine but is torn down at ~30s read past that threshold, so every session looked "healthy", the streak reset, and the client reconnect-stormed forever on a transport that could not hold a tunnel (observed as ~21 minutes of 30s reconnect cycles on a relayed chain). Added a frequency criterion: a strategy that reconnects 4 times within 3 minutes is parked regardless of individual session length, so the client falls through to a working strategy instead of looping.
- **Meek HTTP-polling sessions torn down on a slow keepalive echo.** The shared TUN relay tears a session down if no framed packet arrives within its 30s read timeout - correct for persistent transports, wrong for meek, whose liveness is the poll round-trip rather than tunnel payload. On an idle or degraded channel the server's keepalive echo could take more than one poll round-trip to return, killing an otherwise healthy polling session. A keepalive feeder now injects a synthetic frame off poll liveness (only at a frame boundary, so it cannot corrupt a packet); the relay stays up exactly as long as the poll layer is alive and times out promptly once polls genuinely stop.
- **Fast-reconnect loop guard.** `connectWithRTT` re-used the last successful strategy on a fast path while it was not parked, letting a strategy that connects but whose tunnel dies seconds later loop without ever being parked. More than 3 fast reconnects of one strategy within 5 minutes now forces a full strategy scan. The relay-mode `ConnectForReconnect` path, which retried a strategy up to 5 times with no parking check, now skips a storming (parked) strategy straight to the full scan.

## [1.3.14] - 2026-06-28

### Added

- **Auto-MTU active probe.** Tunnels now discover the largest packet size that actually traverses the path instead of relying on a hand-set `-tun-mtu`. After the TUN handshake the client sends echo probe frames through the data channel itself and the exit reflects same-size replies; the client searches for the ceiling (anchor 1280 -> optimistic jump to the configured cap -> binary search, with retries to distinguish packet loss from an MTU drop) and applies `min(probed, cap)` to the interface via a live MTU update. This measures the real path including relay framing, so relayed chains get their true MTU without per-node tuning. Capability is negotiated (handshake version `0x03` + server flag); peers that do not support it fall back to the existing static MTU negotiation. New `-auto-mtu` flag (default on); `-tun-mtu` becomes the upper bound. Exposes `tiredvpn_local_mtu_probed` and related probe metrics. Android live-raise (VpnService re-establish) is a follow-up; the full probe runs on standalone Linux/macOS today.

## [1.3.13] - 2026-06-27

### Fixed

- **Relay multi-hop MTU blackhole.** On relayed chains (client -> relay -> exit) the relay's upstream leg splits each TUN frame across multiple stego frames, but the exit's H2 TUN receiver expected a whole frame per stego payload and silently dropped anything larger. This capped the effective relay MTU around 996 bytes while direct tunnels carried the full 1400, so large packets over relayed chains were lost (visible as a PMTU blackhole). The exit now reassembles fragmented frames (bounded 128 KiB buffer, resync on malformed length, keepalives preserved), so relayed tunnels carry the full negotiated MTU. The reverse direction was already correct.

### Removed

- Dead buffer-pool helpers in `internal/server/bufpool.go`.

## [1.3.12] - 2026-06-27

### Security

- **Fixed a remote denial of service in ClientHello parsing.** `ExtractSNI` (and `RemoveREALITYExtension`) read into the handshake buffer without bounds checks, so a malformed, short ClientHello sent by any client could panic the server with an index-out-of-range and take down every connection. Both functions now bounds-check before each access, matching the existing safe parser.
- **Stopped logging client secrets and auth tokens at debug level.** Several debug log lines printed a prefix of the client secret and the raw auth token; these were removed so credentials no longer end up in logs.
- **Removed a `panic` from the packet data path.** The Morph padding path called `panic` if `crypto/rand` ever failed mid-stream, which would crash the whole server; it now uses a non-crypto source for padding (the wire format is unchanged) so a transient RNG error can't kill the process.
- **Optional bearer-token authentication for the management API.** The `/clients`, `/stats` and `/health` API had no authentication - safe only on loopback, but a misconfigured `-api-addr 0.0.0.0` exposed unauthenticated client management. A new `-api-token` (or `TIREDVPN_API_TOKEN`) enables `Authorization: Bearer` checking (constant-time comparison); when unset, behavior is unchanged and a warning is logged if the API binds to a non-loopback address. The admin CLI sends the token automatically.

### Removed

- **Dead-code cleanup.** Removed unreachable packages (`internal/proxy`, `internal/tunnel`, `internal/multiport`, the legacy JSON `internal/config/config.go`), unused structures (fake-packet injector, QUIC crypto fragmenter, resilient/health-monitored connections), the pre-pooled client handlers superseded by the pooled ones, duplicate secret/clientID generators, and deprecated unused `serverAddr` fields - about 160 unreachable symbols. No behavior change.

## [1.3.11] - 2026-06-26

### Fixed

- **Idle clients on the HTTP/2-stego strategy no longer reconnect every 30 seconds.** A client with no traffic sends a zero-length keepalive every 10 s and relies on the server echoing it back to reset its 30 s read deadline. Every TUN handler echoed a zero-length keepalive except the HTTP/2-stego one, which silently dropped it - so an idle HTTP/2-stego client received nothing for 30 s, hit its read-deadline, and did a (fast) reconnect. Over a long-RTT or relayed path this caused a brief blip on the first request after a pause and could break a transfer that ran longer than the idle window. The HTTP/2-stego handler now echoes the keepalive like the others.
- **ICMP tunnel key derivation now uses HKDF** instead of an ad-hoc construction, matching the rest of the codebase. Wire-compatible change deployed to both client and server together.

### Changed

- **More hot-path performance work on the strategies** (continuing the perf audit, each verified with `go test -race` and the linter):
  - REALITY reads are now buffered (`bufio`) and use a bounded per-connection decode buffer, instead of reading straight from the socket and retaining a full 16 KB buffer for a few leftover bytes.
  - Client TCP socket buffers raised from 64 KB to 4 MB to match the bandwidth-delay product on high-RTT links (the server upstream was already at 4 MB), so a single connection no longer caps throughput on long-latency paths.
  - A shared TLS client session cache across the TLS strategies enables session resumption, avoiding a full handshake on every reconnect.
- **Flaky timing tests stabilized.** Several tests relied on `time.Sleep` and runner-speed-dependent throughput assertions and intermittently failed in CI; they were rewritten to be deterministic, and the CI skip-list for them was removed so they actually run.

## [1.3.10] - 2026-06-26

### Changed

- **Hot-path performance pass across the transport strategies** (from an internal perf audit, each change verified with `go test -race` and the linter):
  - REALITY (the primary data path): encrypt in place with `XORKeyStream` into a single pooled buffer instead of a separate allocation plus two copies per chunk.
  - Morph: replaced a global RNG mutex with per-goroutine `math/rand/v2`, removing a lock that serialized the whole Morph data plane under concurrent connections.
  - Geneva: use the correct TLS-extension SNI walker (shared with REALITY) instead of a naive `00 00` scan that false-matched inside `key_share`.
  - HTTP polling: replaced a 10 ms busy-wait loop with a condition variable and made `SetReadDeadline` actually take effect.
  - WebSocket padding: build frames in one correctly sized buffer with an unrolled XOR mask and a non-cryptographic mask source.
  - State exhaustion: reuse a single packet buffer instead of 6+ allocations per decoy (byte-identical output verified).
  - HTTP/2 stego: use the standard library hex encoder and drop a dead code path.
  - Probe paths (confusion / anti-probe / SSH camouflage): a lightweight TCP-connect probe instead of a full TLS handshake (less load on server admission control), and they now resolve the same address as Connect (`GetServerAddr`, IPv6-aware).

### Fixed

- **Data race in the mesh strategy.** `relay.Available` was written without holding the lock that readers use; the relay-failure path also recursed instead of looping. Both fixed.

## [1.3.9] - 2026-06-26

### Fixed

- **`apt install tiredvpn` now works on amd64 again.** The APT repository was being published with only the last architecture processed - the amd64 package was missing from the index entirely (`binary-amd64/Packages` was empty), so `apt-get install tiredvpn` failed with "Unable to locate package tiredvpn" on amd64 hosts while arm64 worked. The cause was in the repository publish step: `reprepro removefilter` was scoped only by package and version, so when the loop processed the arm64 `.deb` it removed the amd64 entry of the same version that had just been added (and vice versa), leaving the repo with a single architecture. The filter is now scoped by architecture as well, so each `.deb` only replaces its own arch. (Fixes #45.)

## [1.3.8] - 2026-06-26

### Fixed

- **Relay mode (`-upstream`) now actually forwards client traffic to the upstream server.** In TUN mode the relay never invoked the upstream dialer - `handleTUNModeCore` had no upstream branch, so it always wrote client packets into its own local TUN device instead of proxying them onward, and no connection to the upstream was ever opened. On top of that, the upstream dialer never sent the `TypeStego` dispatch byte before the steganography handshake, so even the address-proxy path failed to authenticate against the upstream (the upstream saw a new connection but never authenticated it). The relay now opens a steganography tunnel to the upstream, performs the TUN handshake, forwards the upstream-assigned IP to the client, and transparently relays raw packet frames in both directions. A relay chain (client → relay → upstream → exit) now works end to end. Requires both the relay and the upstream server to run this version.

## [1.3.7] - 2026-06-25

### Fixed

- **The server no longer runs out of memory under a reconnect storm.** With no admission control, every accepted connection unconditionally spawned a handler goroutine, each holding a peek buffer and a 30 s read deadline; under a flood of probe/reconnect attempts (common under DPI pressure) goroutines piled up without bound and the process ballooned to gigabytes of RSS until the kernel OOM-killed it. Incoming connections are now bounded by a semaphore (`-max-conns`, default 4096): once the limit is reached, new connections are dropped and closed immediately rather than queued, so a storm sheds instead of accumulating, while legitimate clients keep being served. The initial read deadline for unclassified connections was also lowered from 30 s to 5 s so probe connections release their buffers quickly; the full fragmented-handshake deadline still applies once a connection is recognized.

## [1.3.6] - 2026-06-25

### Added

- **kTLS kernel module is auto-loaded on startup.** When kernel TLS offload is supported but the `tls` module isn't loaded, the process now tries to `modprobe tls` once at startup (5 s timeout) and enables offload if it succeeds. If it can't (no root, no modprobe), it logs a clear message and falls back to userspace crypto without blocking startup. For a permanent fix the log hints at adding `tls` to `/etc/modules-load.d/`.

### Fixed

- **The client no longer takes the whole machine offline when the server is unreachable.** It used to bring up the TUN device and install the default route (`0.0.0.0/0`) before the tunnel was connected, so with no connectivity to the server all traffic was black-holed into a dead interface - the host lost the network entirely and sat in a `waiting for network...` loop. Routes are now installed only after a successful connect and handshake; until then host routing is left intact and the client retries in the background.
- **TUN mode now works over the REALITY-mux transport.** The server reassigned a pool IP on every reconnect (ignoring `-tun-ip` and changing the address mid-session), so the interface address stopped matching the tunnel session and packets were dropped, while each reconnect tore down the policy route. IP allocation is now sticky per client: the same client gets the same address across reconnects (remembered in memory and Redis), and the client skips the address swap when the IP is unchanged, so routes stop flapping.
- **QUIC no longer pegs a CPU at 100%.** A failing QUIC accept loop spun without any backoff, retrying instantly forever and burning a full core whenever the listener returned a persistent error. The loop now backs off exponentially (10 ms up to 5 s, reset on a successful accept, interruptible on shutdown) and logs once if it stays degraded. TCP serving is unaffected.
- **Route installation is idempotent.** Adding a route that already existed failed with `file exists` and spammed warnings on every reconnect; route adds now use replace semantics.
- **`tiredvpn -version` no longer segfaults.** The flag is handled at the very start of `main`, before any initialization.
- **The IP pool no longer leaks addresses.** Dynamic (auto-assigned) leases now always carry a finite TTL so the background cleanup can reclaim them when a client disappears without a clean disconnect; sticky leases still survive reconnects within the TTL. A requested IP already held by another client is logged explicitly and falls back to a distinct address (never double-allocated), and out-of-network requested IPs are handled explicitly instead of silently.

## [1.3.5] - 2026-06-25

### Fixed

- **Throughput on long-haul links no longer collapses to ~3 Mbps.** The HTTP/2-stego transport advertised the default flow-control window of 65535 bytes, which caps a single stream at roughly one window per round trip - about 3.4 Mbps at 150 ms RTT, regardless of how much bandwidth the path actually has. On a relayed RU->node A->node B chain where the underlying links sustain 70-90 Mbps, real throughput sat at ~3 Mbps. The initial window is now raised to 4 MB via `SETTINGS_INITIAL_WINDOW_SIZE`, and WINDOW_UPDATE frames are flushed proactively (256 KB threshold) instead of only on the next `Write`, which previously stalled the download direction where the receiver rarely writes. TCP socket buffers on the server and upstream legs were lifted from 64 KB to 4 MB to match the bandwidth-delay product. Measured end to end through the double tunnel, download went from 3 to 11 Mbps. The full gain needs both server and client updated, since the download rate is bounded by the receiver's advertised window.

## [1.3.4] - 2026-06-24

### Added

- **One-line installer and native packages.** `curl -fsSL https://tiredvpn.github.io/tiredvpn/install.sh | sudo bash -s -- --port 443` sets up a server end to end - generates a secret and self-signed cert, starts the service, and prints a `tired://` connection string plus a QR code. Native `.deb`/`.rpm` packages (amd64/arm64) are published to a signed apt/yum repository on GitHub Pages, so `apt install tiredvpn` / `dnf install tiredvpn` work. The package ships a systemd unit in a disabled state; `tiredvpn-init` finishes setup. CI builds and signs the packages and pushes the repo on every release.
- **Server TUN mode in containers.** A new `tun` Docker target (alpine + iptables) whose entrypoint auto-configures `ip_forward` and NAT from `-ip-pool`, a `docker compose --profile tun` service, and a Helm `server.tun.enabled` path (mounts `/dev/net/tun`, NET_ADMIN, hostNetwork). Previously a TUN server never came up in a container.

### Fixed

- **The fake website now convincingly mimics nginx.** It answered probes with an LF-delimited stub (no `Date`, no `Content-Length`, truncated body) that any scanner could tell apart from nginx instantly. It now replies like a stock nginx: CRLF headers in nginx order, live `Date`, real `Content-Length`, `Last-Modified`, an `ETag` in nginx's `hex-hex` form, `Accept-Ranges`, the byte-exact nginx default page (or files from `-fake-root`), HEAD without a body, and keep-alive.
- **`TIREDVPN_SECRET` is now actually read.** The server's error message promised it but the code only took `-secret` from the flag. The secret now falls back to the env var, so a systemd unit can pass it via `EnvironmentFile` instead of the command line.
- **Server `tiredvpn_info` metric reports the real version** instead of a hardcoded `0.2.0`.
- **Documentation audit:** corrected metric names (the monitoring doc listed metrics that don't exist), `-quic-port` default (443 -> 8443), admin flags, the new server `-tun-mtu`/`-config`, the registered Geneva strategy IDs, and the security reporting policy.

## [1.3.3] - 2026-06-23

### Added

- **Configurable server TUN MTU via `-tun-mtu`, lifting the 1280 ceiling.** The client already had `-tun-mtu`, but the server hardcoded its TUN interface and the MTU negotiation to `tun.DefaultMTU` (1280), so `effectiveMTU = min(clientMTU, 1280)` capped every tunnel at 1280 regardless of the client. The server now takes `-tun-mtu` (default 1280) and feeds it to both the shared TUN interface and the per-connection negotiation, so MTU > 1280 works end-to-end when both ends opt in. Both sides validate the range 1280-9000. Default 1280 keeps behavior identical to 1.3.2.

  Measured on an isolated test stand (REALITY tunnel, 100 MB download): ~2.33 MB/s at MTU 1500 vs ~1.78 MB/s at 1280 — roughly +30% download throughput from the larger MSS.

## [1.3.2] - 2026-06-23

### Fixed

- **JNI bridge mangled client arguments with spaces.** The Android entry point joined argv into a single space-separated string and the core split it back with `strings.Fields()`, so any value containing a space was torn apart — notably the canonical morph strategy IDs (e.g. `morph_Yandex Video`), which only survived via a fragile space-free-prefix workaround. `startClient` now takes a real string array (`jobjectArray`, decoded element by element) and the app passes argv as an array, so quoted/space-bearing flags (`-tun-routes`, secrets, morph IDs) arrive intact.
- **Android TUN throughput was throttled by an MTU mismatch.** The VpnService interface came up at MTU 1400 while the core framed packets and clamped TCP MSS against its own 1500 TUN MTU, so outer packets exceeded the real path MTU and hit fragmentation / PMTUD black-holing (worse on download). The interface and the core now default to MTU 1280 (the IPv6 minimum) so framing and clamping agree.

## [1.3.1] - 2026-06-22

### Fixed

- **REALITY reconnect storm that flapped the tunnel every ~1.6s.** `REALITYStrategy` kept a single `muxSess`/`muxConn` on the strategy object and closed it at the start of every `Connect` — a leftover of the intentionally-disabled smux reuse. Because the strategy is shared across the TUN tunnel, the proxy pool and the health checker, any second caller's dial silently tore down the live tunnel's TCP. Sessions died within seconds, the storm detector then parked REALITY for 5 minutes and failed traffic over to far slower polling strategies, which in turn spammed reconnects and tripped the circuit breaker (UDP through the tunnel stopped passing entirely). Each `Connect` now returns a self-contained connection that owns its own TCP, framing and smux session; closing one caller's connection can no longer disturb another's.
- **Storm detector parked the best strategy on startup turbulence.** A 30-second grace window after start and after every network change now ignores the short-lived sessions that legitimately occur while a tunnel settles (handshakes, route setup, transport warm-up), so a genuine storm still parks a strategy but normal churn does not.
- **`reconnects_total` and `connections_total` were always zero in TUN mode.** `IncReconnect` had no callers and `IncConnections` only ran in proxy mode, so the Prometheus counters were blind to reconnects. The TUN client now keeps atomic lifecycle counters and the existing metrics syncer forwards them, also refreshing `last_connect_timestamp`.

### Removed

- **Hosting-provider SNIs from the REALITY cover pool.** `hosting.example` and `cloud.example` are no longer used as cover destinations — fronting a server with its own hosting provider's SNI is a needless correlation for a DPI. The `github.com` family remains as the cover pool.

## [1.2.2] - 2026-06-16

### Fixed

- **Proxy mode was unusable on the embedded/JNI client.** `parseClientArgs` defaulted `TunMode = true` and did not recognize `-listen`, so an embedded client started in proxy mode (no `-tun`, just `-listen`) was forced into TUN setup with no tun-fd and never came up. TUN is now opt-in via `-tun` (which the app's TUN path always passes), and `-listen` / `-http-listen` are parsed into `client.Config`.

## [1.2.1] - 2026-06-16

### Fixed

- **Embedded/JNI client dropped most flags.** `parseClientArgs` (the Android/host-managed entry point in `cmd/tiredvpn/jni_android.go`) was a hand-rolled switch that recognized only ~11 flags and had no default case, so every other flag was silently ignored. Embedded clients (the Android app) passing `-quic`, `-quic-port`, `-rtt-masking`, `-rtt-profile`, `-fallback`, and `-cover` got none of them - those features were dead on mobile. The parser also expected `-cover-host` while the CLI and the app send `-cover`, so the cover host was a guaranteed no-op.
- The parser now honors the full client flag contract (`-quic`, `-quic-port`, `-quic-sni-frag`, `-rtt-masking`, `-rtt-profile`, `-fallback`, `-shaper`, `-shaper-seed`, `-ech`, `-ech-config`, `-ech-public-name`, `-server-v6`, `-prefer-ipv6`, `-fallback-v4`), parsing into the same `client.Config` fields as the CLI path. The Traffic Shaper is built via the same `applyShaperFlag` helper as `runClient`, so embedded and CLI cannot drift. `-cover` is now canonical with `-cover-host` kept as an alias, and unknown flags are logged with `log.Warn` instead of dropped silently.

## [1.1.4] - 2026-06-02

### Added

- **macOS client (NEPacketTunnelProvider)** — the Go core can now run inside a host-managed macOS Network Extension. Adds a `MacOSMode` that, like `AndroidMode`, disables raw-socket/ICMP strategies and host-side route/DNS setup (the host owns the TUN fd, routes, and firewall); a CGo c-archive bridge (`cmd/tiredvpn/cgo_darwin.go`) exposing start/stop with state and log callbacks for the Swift app; a Darwin `utun` device (`internal/tun/tun_darwin.go`); and Makefile targets `build-macos-cli` and `build-macos-lib` (universal arm64+amd64 `libtiredvpn.a`). The `jni_context.go` host-context entrypoint now builds for `darwin` as well as `android`.

### Fixed

- **`admin add` / `admin list` / `admin delete` targeted a non-existent API** — the admin subcommands talked to `/api/clients`, which the server does not route, so every call returned 404. `admin add` also posted `{id, secret}`, but the create endpoint takes `{name}` and generates the id (UUID) and secret server-side. Repointed all three commands to `/clients` and `/clients/{id}`; `add` now sends `name` (plus optional `tun_ip`, `max_conns`, `expires_in`) and reads the server-issued id and secret from the response to build the connection string; `list` decodes the `{clients:[...]}` envelope instead of a bare array. The `-id`/`-secret` flags on `add` are replaced by a required `-name`.

### Changed

- **kTLS upgrade is now performed per-handler at the relay-phase boundary** instead of unconditionally after the TLS handshake. `tired-raw` and `tired-confusion` handlers now call `ktls.TryEnable` after their auth-complete ack write, before the relay goroutines spin up. `tired-morph`, `tired-stego`, `tired-ws`, and `tired-polling` continue to run without kTLS pending Phase 2 (handler-level framer/upgrade rework). Behaviour-equivalent for end users; eliminates the EBADMSG race that the static `kTLSUnsafe` exclusion list was a workaround for. Also adds `ClientRegistry.SwapConn` so registry-tracked handlers can update the stored connection pointer after the kTLS swap, keeping forced-disconnect `Close()` targeting the live socket wrapper instead of the stale `*tls.Conn`. Includes an in-process e2e regression test (`TestRawTunnelKTLSHandover`) that catches future regressions where a TLS-stack read is reintroduced after `TryEnable`.
- **kTLS Phase 2 — `tired-stego`, `tired-morph`, `tired-ws` migrated onto per-handler kTLS.** `tired-stego` now reads the HTTP/2 preface manually (`readH2Preface`), upgrades to kTLS, then builds the framer over the post-Enable conn (`newH2Framer`). `tired-ws` server- and client-side replace `bufio.Reader` parsing with byte-exact `readHTTPRequestExact` / `readWSUpgradeResponseExact` so the upgrade headers do not over-read past `\r\n\r\n` into bytes the kernel TLS counter has already advanced past. **`tired-morph` is a hard cutover**: the wire protocol gains a 1-byte server-to-client ack written immediately after auth verification (early-ack design); old morph clients that don't read this byte will desync — coordinate the deploy. The `kTLSUnsafe` exclusion symbol is now gone entirely; `TestKTLSUnsafeMapRemoved` codifies the invariant. `tired-polling` stays without kTLS — every poll opens a fresh TCP connection (`Connection: close`), so the relay-phase amortization that makes kTLS worthwhile does not apply; documented in the design spec.

## [1.1.3] - 2026-05-06

### Fixed

- **HTTP/2 Steganography and WebSocket Salamander on kTLS-capable hosts** — disabled kTLS for `tired-stego` and `tired-ws` ALPN connections. Both protocols send application data immediately after the TLS handshake; the Go TLS stack may buffer the first record before `ktls.Enable()` is called, causing the kernel's AEAD sequence counter to be out of sync and failing decryption with `EBADMSG`. Consistent with the existing exclusion of `tired-morph` and `tired-polling`.

## [1.1.2] - 2026-05-06

### Fixed

- **Traffic Morph strategies** (Yandex, VK, Baidu, Aparat Video) — increased TLS ClientHello fragment size from 2 bytes to 64 bytes, reducing TCP segment count from ~750 to ~24. The extreme fragmentation caused reliable timeouts on high-latency paths where the last segments of a 1500-byte ClientHello were dropped.
- **Server TLS reassembly timeout** — replaced per-chunk 5-second deadline with a single 30-second connection deadline, preventing premature timeout on fragmented TLS records.
- **Benchmark probe timeout** — increased per-strategy probe timeout from 10 s to 30 s to accommodate slow paths.

## [1.1.1] - 2026-05-05

### Added

- **`-benchmark-json` flag** — machine-readable JSON output for all bypass strategies (`available`, `blocked`, `timeout`, `latency_ms`, `fastest`). Powers the daily availability reports published to `reports/`.

### Fixed

- `context canceled` errors now correctly classified as `timeout` (not `blocked`) in benchmark output.
- Zero-latency strategies (`latency_ms = 0`) now included in JSON output.
- Debug strategy summary redirected to stderr to avoid corrupting JSON stdout.
- `ldflags` version correctly propagated into client package before `Run()`.

## [1.1.0] - 2026-05-04

### Added

- **Traffic Shaper** — new behavioural masking layer (`internal/shaper`) that decouples DPI shape from TLS transport. Distribution engines (Histogram, LogNormal, Pareto, MarkovBurst), four ready-made presets (`chrome_browsing`, `youtube_streaming`, `random_per_session`, `bittorrent_idle`) and a `cmd/shaper-dump` utility for χ² / Jupyter visualization.
- **TOML configuration** — `tiredvpn client|server --config <path>` (`internal/config/toml`). Strict validation via `pelletier/go-toml/v2 DisallowUnknownFields`, precedence CLI > TOML > defaults, full field reference in [`internal/config/toml/MIGRATION.md`](internal/config/toml/MIGRATION.md).
- Example configs: [`configs/client.example.toml`](configs/client.example.toml), [`configs/server.example.toml`](configs/server.example.toml). Regression-tested by `TestExampleConfigs_LoadCleanly`.
- `presets.IsDataPlaneSafe(name)` accessor and `DataPlaneSafe` flag on every registered preset.
- `presets.ByNameAllowAny` entry point for cover-traffic callers that need access to non-data-plane presets.
- Real-tunnel TCP e2e test (`internal/integration/tunnel_e2e_test.go`, build tag `integration_e2e`) that loads both sides from TOML and verifies byte-perfect 1 MiB roundtrip.
- Documentation: [`docs/client.md`](docs/client.md) and [`docs/server.md`](docs/server.md) gained "Configuration via TOML" and "Traffic Shaper" sections; [`internal/shaper/README.md`](internal/shaper/README.md) carries the final performance table.

### Performance

- Shaped-write throughput on `chrome_browsing` improved **109×** (1.75 → ~191 MB/s on loopback TCP, 16 MiB workload). Heap traffic dropped **12×** (~70 MB → ~5.8 MB per transfer), allocations −24%.
- The pipeline now runs an async pacer goroutine with sleep coalescing, adaptive throttling on queue overflow, a 50 ms inter-frame delay cap, and `writev` (`net.Buffers`) coalescing. Frame buffers are pulled from a 4-bucket `sync.Pool`; `Wrap` and `Unwrap` reuse output slices via a new `Shaper.Release` method.
- Honest trade-off: ~80% throughput overhead vs. unshaped Noop remains in the pacer goroutine handoff. Operators who do not need DPI shape masking should omit `[shaper]` from their TOML — the rest of the anti-DPI stack (REALITY, port-hop, RTT masking) is fully effective on its own.

### Breaking

- Shaper preset `bittorrent_idle` is no longer accepted in data-plane configs (`shaper.preset = "bittorrent_idle"` returns `ErrPresetNotDataPlaneSafe`). Its ~7 s median inter-arrival is suitable for cover-traffic generation only; cover-traffic emitters must call `presets.ByNameAllowAny`. `random_per_session` now picks only from data-plane-safe basis presets.

### Changed

- `version` is now passed through `-ldflags` from `git describe` at release build time. Local development builds report `dev`.

## [1.0.3] - 2026-04-09

### Added

- **E2E integration testing in CI** — server starts on localhost, client connects via SOCKS5, real HTTP requests verified through the tunnel
- **Strategy benchmark in CI** — 19 strategies probed against localhost server on every push
- **Integration test job** — runs porthopping, QUIC Salamander, mux, and server tests without `-short` flag
- README: comparison table with other VPN tools, community links, star history badge

### Fixed

- Fixed WebSocket Padded integration tests — server address was discarded (`_ = addr`), now passed via Manager
- Fixed `TestDefaultPaddingMode` — assertion updated to match actual default (Minimal)
- Fixed `TestConfusedConnWrite` data race — replaced shared variable with channel synchronization
- Pinned `trivy-action` from `@master` to `@v0.35.0` (supply chain hardening)
- Removed Telegram links from README community section

## [1.0.2] - 2026-04-08

### Changed

- Upgraded smux from v1.5.57 to v2.0.1 — improved multiplexing performance
- Upgraded Docker CI actions: setup-buildx v4, build-push v7, login v4
- Added test coverage reporting to CI pipeline
- Release workflow now gates on passing tests and lint before building artifacts

## [1.0.1] - 2026-04-05

### Fixed

- Fixed `ktls.Enable()` return type on non-Linux platforms (was `bool`, now `*Conn`)
- Applied `gofmt -s` formatting across all Go files

### Changed

- Refactored `server.Run()`, `handleHTTP2()`, `strategy.NewDefaultManager()`, `client.Run()`, `tun.RunTUNRelayWithCallbacks()` — extracted helpers to reduce cyclomatic complexity
- Removed darwin/windows from release builds (TUN requires Linux kernel)

## [1.0.0] - 2026-04-03

### Added

- **Adaptive strategy engine** — probes available transports, ranks by latency/reliability, falls back seamlessly mid-session
- **20+ DPI bypass strategies**:
  - REALITY — impersonates real TLS handshakes of legitimate websites
  - QUIC Salamander — UDP transport with packet padding to defeat traffic analysis
  - HTTP/2 Steganography — tunnel data inside real HTTP/2 frames
  - WebSocket Padded — WebSocket framing with random padding
  - Traffic Morphing — statistically matches CDN/streaming traffic patterns
  - Protocol Confusion — mixes protocol signatures to confuse DPI classifiers
  - Geneva — country-specific packet manipulation (Russia, China, Iran, Turkey)
  - HTTP Polling — covert data transfer over chunked HTTP responses
  - Anti-Probe — active probe detection and response
  - State Exhaustion — forces DPI state machine resets
  - ECH (Encrypted Client Hello) — hides SNI from deep inspection
  - TLS Mimicry — mirrors TLS fingerprints of popular browsers
  - QUIC SNI Fragmentation — splits SNI across multiple QUIC packets
  - Mux (smux) — multiplexed streams over a single connection
  - RTT Masking — randomizes inter-packet timing
  - ICMP Tunnel (stealth) — data transport over ICMP echo
  - Port Hopping — random, sequential, and Fibonacci port rotation
  - IPv6 Transport — dual-stack with automatic fallback
  - Mesh — distributed relay network
- **Post-quantum cryptography** — ML-KEM-768 (key encapsulation) + ML-DSA-65 (signatures)
- **TUN mode** — full system traffic tunneling (Linux)
- **SOCKS5 and HTTP proxy** modes
- **Multiplexed connections** via smux for efficient stream management
- **Client management** — Redis backend, REST API, QR code generation for mobile provisioning
- **Docker support** — multi-stage builds for minimal images
- **Prometheus-compatible metrics** endpoint
- **Android JNI integration** — compiled as `c-shared` for embedding in the Android client
- **Multi-hop routing** — chain multiple servers for additional anonymity
- **ALPN-based routing** — single port serves multiple protocols transparently
- **Fake website** — unauthenticated visitors see a real-looking HTTPS site; the server is indistinguishable from nginx
