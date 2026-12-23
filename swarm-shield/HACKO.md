# Swarm Shield in Hacko

Start Hacko, Swarm Shield protection is on. Nothing to set
up, on the PC, in GitHub Actions and on a server.

## What is on by default

Built into Hacko itself, Node and C++, always on:

- Token bucket rate limits on signup, login and the other
  protected routes, burst then steady refill.
- Adaptive load tightening: if protected routes get
  hammered, every limit halves, then quarters under heavier
  load, so a flood slows itself down instead of taking
  Hacko down. Normal use never reaches it.
- Backpressure queues on live event streams, targeted
  fan-out, coalesced presence, ring redelivery.

/api/health reports it: swarmShield on, with the load level.

## The Go service

This folder is Sami's swarm-shield repo. The Go app is in
the inner swarm-shield folder, same layout as the repo.
Licence and copyright kept. It runs beside Hacko on port
8080 where Go is available. GitHub Actions builds and
starts it automatically, local to the runner. On a Linux
server, scripts/start-swarm-shield.sh or swarm-shield.service
runs it. On Windows it does not run and does not need to,
the built in protection covers the PC with no Go install.

What runs in it, all on by default, no setup:

- Rate limiting, adaptive load, circuit breaker.
- Proof of work challenges, JWT auth, API keys.
- Policy language, policies in the policies folder.
- WebRTC peer signalling and mesh.
- Swarm consensus: every IP gets a reputation score.
  Hacko rate limit reports, load shedding and bad proof of
  work drop the score a step at a time, under the
  threshold the IP is blocked and Hacko refuses it.
  Normal requests are never scored, so real people are
  not blocked. Scores decay back over time.
- Gossip: with more than one server, blocked IPs are
  shared between them over signed HTTP updates, and so
  are unblocks when a score decays back. A server that
  was down resyncs what it missed when it returns. One
  server needs nothing. For more, set the same
  CONSENSUS_SECRET on each and CONSENSUS_PEERS to a comma
  list like id@http://host:8080,id2@http://host2:8080.
  CONSENSUS_PEER_ID optionally names this server; use
  that name as its id in the other servers' peer lists.
  Proven end to end by npm run test:gossip, two real
  servers plus Hacko wired to the second one.
- Metrics: counters for requests, rate limit hits, blocks,
  gossip, load shedding and more, plain text at /metrics
  and in /api/stats. No Prometheus, no Grafana.
- Storage: API keys, audit entries and metrics snapshots
  kept in memory, capped so a flood cannot grow it
  forever. No Postgres. Nothing survives a restart.

It does not proxy Hacko traffic, Hacko talks to it
directly. When a Hacko rate limit refuses a request, Hacko
reports that address to Swarm Shield. Its reputation score
drops a step each report, about four reports block the
address, and Hacko reads the blocked list back every two
seconds and refuses those addresses on API, OAuth and SCIM
routes. One hit never blocks anyone. Scores decay back and
blocks lift. If the Go service is down, Hacko fails open on
its built in limits and picks the list up again when it
returns. The report and blocked endpoints need the shared
HACKO_SHIELD_SECRET, or loopback only when none is set.
Proof of work stays in the Go service only, Hacko signups
use the built in rate limits so real people are not slowed
down.

TURN is routed through it too. Allocation and refresh check
the blocked list first, a blocked address gets TURN 403 and
no relay. Bad TURN credentials, quota hits, request floods
and relay floods are reported like Hacko route abuse, so
reputation drops and gossip blocks the address on other
servers. Credentials are only issued to signed in users,
short lived and tied to the user. Call check shows TURN on
with host and port, plus Swarm Shield on or off. Media relay
stays in Hacko TURN for speed, packets do not go through
the Go service. If the Go service is down, TURN fails open
on its own auth and quotas, never as an open relay. Proven
by npm run test:turn-shield with real TURN clients.

## Left out, and why

Only the setup heavy parts of the repo are out:

- Grafana dashboards and Prometheus config: metrics are
  plain text at /metrics instead, nothing to install.
- Postgres and Redis: storage is in memory instead.
  Redis was never used by the code, only a config flag.
- Docker, Helm and the deploy folder: Hacko already has
  its own start scripts and service files.
- Credential setup scripts: nothing needs credentials,
  the consensus secret is made for the run if not set.
- package-lock.json at the repo root: no npm deps to lock.

The repo had no .env, secrets, binaries or databases in
it, so nothing like that shipped.
