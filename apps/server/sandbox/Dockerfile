# 语梭 Yusuo 群组 5 GB 远程办公沙箱基础镜像（yusuo-sandbox:base）
#
# 构建（Linux 宿主机 Docker Engine）：
#   docker build -t yusuo-sandbox:base apps/server/sandbox
# SECURITY:
#   1. 镜像内不包含任何 OpenAI Key / COS 凭据 / 数据库口令，容器运行时不得挂载 Docker Socket；
#   2. 以非 root 用户 1000:1000 运行，根文件系统只读（--read-only），/workspace 数据卷独占可写；
#   3. 内置 sshd 仅监听 Unix Socket/容器内回环，由服务端 WSS 隧道转发，不映射任何宿主机端口。
ARG BASE_IMAGE=debian:bookworm-slim
FROM ${BASE_IMAGE}

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        git \
        openssh-server \
        python3 \
        python3-pip \
        python3-venv \
        ripgrep \
        jq \
        tmux \
        util-linux \
        nodejs \
        npm \
        zstd \
        sudo \
        procps \
        less \
        nano \
        make \
        gcc \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 1000 -s /bin/bash yusuo \
    && mkdir -p /workspace /etc/yusuo \
    && chown 1000:1000 /workspace \
    && printf 'PasswordAuthentication no\nPermitRootLogin no\nPubkeyAuthentication yes\nAllowUsers yusuo\n' \
        > /etc/ssh/sshd_config.d/yusuo.conf \
    && chmod 1777 /tmp

WORKDIR /workspace
USER 1000:1000

# 容器仅作为常驻工作区，具体命令由 SandboxRunner 通过 docker exec 下发；不暴露任何端口。
CMD ["sleep", "infinity"]
