# docker build -t rmbt-server .
# A smaller one, without a shell: --build-arg BASE=gcr.io/distroless/cc-debian13
ARG BASE=debian:trixie-slim

FROM rust:1-slim-trixie AS build
WORKDIR /src
COPY . .
# What the server reports as its version, such as v1.0.0.
ARG VERSION=
RUN RMBT_SERVER_VERSION="$VERSION" cargo build --locked --release \
    && bash packaging/licenses.sh "$(rustc --print host-tuple)" /licenses

FROM $BASE
LABEL org.opencontainers.image.source=https://github.com/tgivslife/rmbt-server-rs \
      org.opencontainers.image.licenses=Apache-2.0
COPY --from=build /src/target/release/rmbt-server /usr/local/bin/
COPY --from=build /src/LICENSE /src/NOTICE /usr/share/doc/rmbt-server/
COPY --from=build /licenses /usr/share/doc/rmbt-server/licenses/
# Key file and certificate go here. Then their names are enough in the options.
WORKDIR /etc/rmbt-server
# Not root. A number, as Kubernetes cannot tell from a name whether it is root.
USER 10001:10001
ENTRYPOINT ["rmbt-server"]
CMD ["--help"]
