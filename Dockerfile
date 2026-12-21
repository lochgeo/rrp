FROM rust:1-bookworm AS build

ARG RRP_VERSION=dev
ARG RRP_COMMIT=unknown
ARG RRP_BUILD_DATE=unknown

WORKDIR /src
COPY . .
RUN RRP_VERSION=$RRP_VERSION RRP_COMMIT=$RRP_COMMIT RRP_BUILD_DATE=$RRP_BUILD_DATE \
    cargo build --release --locked

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/rrp /rrp
EXPOSE 8080 9090
ENTRYPOINT ["/rrp"]
