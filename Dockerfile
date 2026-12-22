FROM gcc:14 AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    libssl-dev libsqlite3-0 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY hacko-server.cpp Makefile ./
COPY src ./src
RUN make

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    libssl3 libsqlite3-0 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
RUN useradd -m hacko && mkdir -p /app/data/uploads && chown -R hacko:hacko /app
COPY --from=build /app/hacko-server ./hacko-server
COPY public ./public
USER hacko
ENV PORT=3000 DATA_FILE=/app/data/hacko.db UPLOAD_DIR=/app/data/uploads
EXPOSE 3000
CMD ["./hacko-server"]
