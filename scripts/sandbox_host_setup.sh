#!/usr/bin/env bash
# 语梭 Yusuo Stage 8 群组沙箱 Linux 宿主初始化脚本（需 root / sudo）
#
# 用法：
#   sudo bash scripts/sandbox_host_setup.sh install
#   sudo bash scripts/sandbox_host_setup.sh prepare <group_uuid>
#   sudo bash scripts/sandbox_host_setup.sh teardown <group_uuid>
#   sudo bash scripts/sandbox_host_setup.sh firewall
#
# 安全不变量：
#   1. 5 GB 稀疏 ext4 环回镜像，内核级 hard quota，超写报 ENOSPC；
#   2. DOCKER-USER 规则阻断沙箱网段访问回环、云元数据与全部 RFC1918/CGNAT 私有网段；
#   3. 不修改现有 Caddy / PostgreSQL / 其他容器，只操作 yusuo-sandbox-net 与独立目录。
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SANDBOX_ROOT="${YUSUO_SANDBOX_ROOT:-/var/lib/yusuo/sandboxes}"
NETWORK="${YUSUO_SANDBOX_NETWORK:-yusuo-sandbox-net}"
IMAGE="${YUSUO_SANDBOX_IMAGE:-yusuo-sandbox:base}"
BASE_IMAGE="${YUSUO_SANDBOX_BASE_IMAGE:-debian:bookworm-slim}"
QUOTA_BYTES=5368709120
# 169.254.0.0/16 covers the whole link-local metadata range; Tencent Cloud CVM
# exposes metadata at 169.254.0.23 (metadata.tencentyun.com), not only 169.254.169.254.
BLOCKED_CIDRS=("127.0.0.0/8" "169.254.0.0/16" "10.0.0.0/8" "172.16.0.0/12" "192.168.0.0/16" "100.64.0.0/10")

short_id() { printf '%s' "$1" | tr -d '-' | cut -c1-12; }

ensure_network() {
  if ! docker network inspect "$NETWORK" >/dev/null 2>&1; then
    docker network create \
      --opt com.docker.network.bridge.enable_icc=false \
      "$NETWORK" >/dev/null
    echo "[ok] network created: $NETWORK"
  else
    echo "[ok] network exists: $NETWORK"
  fi
}

ensure_image() {
  if docker image inspect "$IMAGE" >/dev/null 2>&1; then
    echo "[ok] image exists: $IMAGE"
    return
  fi
  echo "[..] building $IMAGE from BASE_IMAGE=$BASE_IMAGE"
  docker build --build-arg "BASE_IMAGE=$BASE_IMAGE" -t "$IMAGE" "$REPO_DIR/apps/server/sandbox"
}

apply_firewall() {
  local subnet
  subnet="$(docker network inspect "$NETWORK" -f '{{(index .IPAM.Config 0).Subnet}}')"
  if [ -z "$subnet" ]; then
    echo "[err] cannot resolve subnet of $NETWORK" >&2
    return 1
  fi
  # 允许已建立连接回包，随后按目标网段逐条 DROP（幂等）
  iptables -C DOCKER-USER -s "$subnet" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null \
    || iptables -I DOCKER-USER -s "$subnet" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  for cidr in "${BLOCKED_CIDRS[@]}"; do
    iptables -C DOCKER-USER -s "$subnet" -d "$cidr" -j DROP 2>/dev/null \
      || iptables -I DOCKER-USER -s "$subnet" -d "$cidr" -j DROP
  done
  echo "[ok] DOCKER-USER rules applied for $subnet"
}

prepare_workspace() {
  local group_id="$1" short dir img mnt
  if ! [[ "$group_id" =~ ^[0-9a-fA-F-]{16,40}$ ]]; then
    echo "[err] invalid group id" >&2
    return 1
  fi
  short="$(short_id "$group_id")"
  dir="$SANDBOX_ROOT/$short"
  img="$dir/workspace.img"
  mnt="$dir/workspace"
  mkdir -p "$mnt"
  if [ ! -f "$img" ]; then
    truncate -s "$QUOTA_BYTES" "$img"
    mkfs.ext4 -q -F "$img"
    echo "[ok] created 5 GiB sparse ext4 image: $img"
  fi
  if ! mountpoint -q "$mnt"; then
    mount -o loop "$img" "$mnt"
    echo "[ok] mounted $img -> $mnt"
  fi
  chown 1000:1000 "$mnt"
  echo "$mnt"
}

teardown_workspace() {
  local group_id="$1" short mnt
  short="$(short_id "$group_id")"
  mnt="$SANDBOX_ROOT/$short/workspace"
  if mountpoint -q "$mnt"; then
    umount "$mnt"
    echo "[ok] umounted $mnt"
  fi
  # 调用方必须在快照回传成功后才会 teardown。删除已卸载的 5 GiB 稀疏镜像与空目录，
  # 否则 loop 镜像已分配的块不会因容器内 rm 而自动归还宿主机文件系统。
  local img="$SANDBOX_ROOT/$short/workspace.img"
  if [ -f "$img" ]; then
    rm -f "$img"
    echo "[ok] removed local workspace image for $short"
  fi
  rmdir "$mnt" 2>/dev/null || true
  rmdir "$SANDBOX_ROOT/$short" 2>/dev/null || true
}

status() {
  echo "== network =="; docker network inspect "$NETWORK" -f '{{.Name}} {{(index .IPAM.Config 0).Subnet}}' 2>&1 || true
  echo "== image =="; docker image inspect "$IMAGE" --format '{{.RepoTags}} {{.Size}}' 2>&1 || true
  echo "== DOCKER-USER =="; iptables -S DOCKER-USER 2>&1 | head -20 || true
  echo "== loop mounts =="; mount | grep "$SANDBOX_ROOT" || true
}

install_systemd() {
  local unit=/etc/systemd/system/yusuo-sandbox-firewall.service
  cat > "$unit" <<EOF
[Unit]
Description=Yusuo sandbox DOCKER-USER firewall rules
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/bash $REPO_DIR/scripts/sandbox_host_setup.sh firewall
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now yusuo-sandbox-firewall.service
  echo "[ok] installed and started yusuo-sandbox-firewall.service"
}

case "${1:-}" in
  install)
    ensure_network
    ensure_image
    apply_firewall
    install_systemd
    ;;
  firewall) apply_firewall ;;
  install-systemd) install_systemd ;;
  prepare) prepare_workspace "${2:?group_id required}" ;;
  teardown) teardown_workspace "${2:?group_id required}" ;;
  status) status ;;
  *)
    echo "usage: $0 {install|firewall|prepare <group_id>|teardown <group_id>|status}" >&2
    exit 2
    ;;
esac
