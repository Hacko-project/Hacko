FROM gcc:14 AS build
WORKDIR /app
COPY hacko-server.cpp Makefile ./
COPY src ./src
RUN make

FROM debian:bookworm-slim
WORKDIR /app
RUN useradd -m hacko && mkdir -p /app/data /app/uploads && chown -R hacko:hacko /app
COPY --from=build /app/hacko-server ./hacko-server
COPY public ./public
USER hacko
ENV PORT=3000
EXPOSE 3000
CMD ["./hacko-server"]
