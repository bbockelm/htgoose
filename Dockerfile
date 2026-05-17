# Use Rocky Linux 9 as base — matches the golang-htcondor devcontainer so
# anything that builds against the bindings here builds the same way upstream.
FROM rockylinux:9

ENV GO_VERSION=1.25.7 \
    GOPATH=/go \
    PATH=/usr/local/go/bin:/go/bin:$PATH \
    CONDOR_CONFIG=/etc/condor/condor_config

# Basic development tools and dependencies.
RUN dnf update -y && \
    dnf install -y \
    wget \
    git \
    gcc \
    gcc-c++ \
    make \
    tar \
    which \
    procps-ng \
    vim \
    sudo \
    python3 \
    python3-pip \
    && dnf clean all

# Install Go.
RUN ARCH=$(uname -m) && \
    if [ "$ARCH" = "aarch64" ]; then GOARCH="arm64"; else GOARCH="amd64"; fi && \
    wget -q https://go.dev/dl/go${GO_VERSION}.linux-${GOARCH}.tar.gz && \
    tar -C /usr/local -xzf go${GO_VERSION}.linux-${GOARCH}.tar.gz && \
    rm go${GO_VERSION}.linux-${GOARCH}.tar.gz

# golangci-lint, matched to the version pinned in golang-htcondor.
RUN curl -sSfL https://raw.githubusercontent.com/golangci/golangci-lint/master/install.sh | sh -s -- -b /usr/local/bin v2.6.1

# pre-commit (used by the same hook setup as golang-htcondor).
RUN pip3 install --no-cache-dir pre-commit

# Node.js 20 + npm for building the htgoose Next.js frontend
# (web/) into the static export embedded by `make build-embedded`
# / `make demo`. Rocky 9 ships nodejs via the AppStream module
# system; the 20.x track is the current LTS.
RUN dnf -y module enable nodejs:20 && \
    dnf -y install nodejs npm && \
    dnf clean all

# HTCondor repository + client. htgoose talks to a real HTCondor pool, so
# having the client tools and headers in the dev image keeps integration
# work self-contained.
RUN dnf install -y 'dnf-command(config-manager)' && \
    dnf config-manager --set-enabled crb && \
    dnf install -y epel-release && \
    cd /etc/yum.repos.d && \
    wget https://htcss-downloads.chtc.wisc.edu/repo/25.x/htcondor-release-current.el9.noarch.rpm && \
    dnf install -y htcondor-release-current.el9.noarch.rpm && \
    dnf clean all

RUN dnf install -y 'condor >= 25.7.2' && \
    dnf clean all

WORKDIR /workspace

# Non-root dev user (works under Codespaces too).
RUN useradd -m -s /bin/bash -u 1000 vscode && \
    echo "vscode ALL=(ALL) NOPASSWD:ALL" >> /etc/sudoers.d/vscode && \
    mkdir -p /go && \
    chown -R vscode:vscode /go /workspace

USER vscode

# Pre-install commonly used Go tools so the first `go build` is fast.
RUN go install golang.org/x/tools/gopls@latest && \
    go install github.com/go-delve/delve/cmd/dlv@latest && \
    go install honnef.co/go/tools/cmd/staticcheck@latest

WORKDIR /workspace

CMD ["/bin/bash"]
