FROM rust:1.100-slim AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p musecutor-server -p musecutor-executor -p musecutor-client

FROM debian:bookworm-slim
RUN useradd --system --no-create-home musecutor
COPY --from=build /src/target/release/musecutor-server /usr/local/bin/
COPY --from=build /src/target/release/musecutor-executor /usr/local/bin/
COPY --from=build /src/target/release/musecutor-client /usr/local/bin/
COPY --from=build /src/target/release/musecutor-keygen /usr/local/bin/
USER musecutor
ENTRYPOINT ["/usr/local/bin/musecutor-server"]
