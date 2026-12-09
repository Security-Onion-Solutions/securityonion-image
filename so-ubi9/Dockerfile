FROM ghcr.io/security-onion-solutions/ubi9:9.9

LABEL maintainer="Security Onion Solutions, LLC"
LABEL description="Patched UBI9 base image shared by Security Onion containers"

RUN dnf update -y && \
    dnf install -y --nodocs --allowerasing ca-certificates curl glibc-langpack-en && \
    dnf clean all
