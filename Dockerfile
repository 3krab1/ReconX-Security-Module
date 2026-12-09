# syntax=docker/dockerfile:1

# ---------------------------------------------------------------------
# Go security tools (built in a separate stage so the runtime image does
# not need a Go toolchain).
# ---------------------------------------------------------------------
FROM golang:1.25-bookworm AS tools

ENV CGO_ENABLED=0
ENV GOPATH=/go
ENV PATH=$GOPATH/bin:$PATH

RUN go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest && \
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest && \
    go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest && \
    go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest && \
    go install -v github.com/projectdiscovery/katana/cmd/katana@latest && \
    go install -v github.com/ffuf/ffuf/v2@latest && \
    go install -v github.com/OJ/gobuster/v3@latest && \
    go install -v github.com/owasp-amass/amass/v4/cmd/amass@latest

# ---------------------------------------------------------------------
# Runtime image
# ---------------------------------------------------------------------
FROM python:3.11-slim

# nmap and dig come from apt. WhatWeb is a Ruby tool, available as a
# Debian package. Keep the container root because Nmap OS detection
# (-O) and raw-socket scans need NET_RAW/NET_ADMIN; see the README
# security notes before changing this to a non-root user.
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap \
        dnsutils \
        whatweb \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=tools /go/bin/subfinder /usr/local/bin/subfinder
COPY --from=tools /go/bin/httpx /usr/local/bin/httpx
COPY --from=tools /go/bin/nuclei /usr/local/bin/nuclei
COPY --from=tools /go/bin/naabu /usr/local/bin/naabu
COPY --from=tools /go/bin/katana /usr/local/bin/katana
COPY --from=tools /go/bin/ffuf /usr/local/bin/ffuf
COPY --from=tools /go/bin/gobuster /usr/local/bin/gobuster
COPY --from=tools /go/bin/amass /usr/local/bin/amass

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PATH=/usr/local/bin:$PATH

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"

CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000"]
