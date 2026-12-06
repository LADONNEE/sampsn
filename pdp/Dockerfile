# Community edition. Build from the repo root: docker build -f pdp/Dockerfile -t action-firewall-pdp .
# (Enterprise: enterprise/pdp-ee/Dockerfile.)
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock rustfmt.toml ./
COPY pdp pdp
# Build without the Enterprise workspace member (absent from the public repository anyway).
RUN sed -i 's#, "enterprise/pdp-ee"##' Cargo.toml && cargo build --release -p action-firewall-pdp --bin pdp

FROM gcr.io/distroless/cc-debian12:nonroot
LABEL org.opencontainers.image.title="action-firewall-pdp" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.description="SAMPSN decision engine for AI agent actions (Cedar, ext_authz, approvals, signed audit)" \
      org.opencontainers.image.vendor="LADONNEE Consulting" \
      org.opencontainers.image.source="https://github.com/LADONNEE/action-firewall-core"
COPY --from=build /src/target/release/pdp /usr/local/bin/pdp
COPY policies /etc/action-firewall/policies
ENV PDP_POLICY_DIR=/etc/action-firewall/policies/starter
USER 65532:65532
EXPOSE 8181 9000
ENTRYPOINT ["/usr/local/bin/pdp"]
