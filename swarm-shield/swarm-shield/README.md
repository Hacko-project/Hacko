# Swarm Shield

The Go service. Run it with nothing set up:

    go run main.go

It listens on port 8080. Health at /healthz, stats at
/api/stats. Settings are optional env vars, see .env.example.
In Hacko, scripts/start-swarm-shield.sh builds and runs it.
