FROM gcc:14 AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    libssl-dev libsqlite3-0 zlib1g-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY hacko-server.cpp hacko-turn.cpp Makefile ./
COPY src ./src
RUN make all

# TURN server image. Build it with: docker build --target turn .
# It needs HACKO_TURN_SECRET and HACKO_TURN_EXTERNAL_IP set, and UDP
# ports published. See SERVER.md, Calls and TURN.
FROM debian:bookworm-slim AS turn
RUN apt-get update && apt-get install -y --no-install-recommends \
    libssl3 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
RUN useradd -m hacko && chown -R hacko:hacko /app
COPY --from=build /app/hacko-turn ./hacko-turn
USER hacko
ENV HACKO_TURN_PORT=3478 HACKO_TURN_RELAY_MIN=49152 HACKO_TURN_RELAY_MAX=49451
# Relay range 49152-49451/udp must be published too, EXPOSE is
# only a note, the compose file or run command opens the ports.
EXPOSE 3478/udp 3478/tcp 49152-49451/udp
CMD ["./hacko-turn"]

FROM debian:bookworm-slim AS hacko
RUN apt-get update && apt-get install -y --no-install-recommends \
    libssl3 libsqlite3-0 zlib1g && rm -rf /var/lib/apt/lists/*
WORKDIR /app
RUN useradd -m hacko && mkdir -p /app/data/uploads && chown -R hacko:hacko /app
COPY --from=build /app/hacko-server ./hacko-server
COPY --from=build /app/hacko-turn ./hacko-turn
COPY public ./public
USER hacko
ENV PORT=3000 DATA_FILE=/app/data/hacko.db UPLOAD_DIR=/app/data/uploads
# Relay range 49152-49451/udp must be published too for calls.
EXPOSE 3000 3478/udp 3478/tcp 49152-49451/udp
CMD ["./hacko-server"]
