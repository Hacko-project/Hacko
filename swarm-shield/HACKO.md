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

This folder is Sami's swarm-shield repo, stripped to the
working core: rate limiting, adaptive load, circuit breaker,
proof of work, JWT auth, policy language, WebRTC peer
signalling. Licence and copyright kept. The Go app is in the
inner swarm-shield folder, same layout as the repo.

Removed because Hacko does not need them: Grafana,
Prometheus, Postgres, Redis, Docker, Helm, the consensus
mesh, and the credential setup scripts. No database, no
cache, no dashboards, no separate setup anywhere.

The Go service runs beside Hacko on port 8080 where Go is
available. GitHub Actions builds and starts it automatically,
local to the runner. On a Linux server,
scripts/start-swarm-shield.sh or swarm-shield.service runs
it. On Windows it does not run and does not need to, the
built in protection covers the PC with no Go install. To run
it there anyway, build once with Go and set
HACKO_SWARM_SHIELD=1 in .env.

It does not sit in front of Hacko and does not proxy Hacko
traffic. Proof of work stays in the Go service only, Hacko
signups use the built in rate limits so real people are not
slowed down.

Two small changes from the repo copy: a stray environment
details block was removed from the top README, and the parts
listed above were deleted. The repo had no .env, secrets,
binaries or databases in it, so nothing like that shipped.
