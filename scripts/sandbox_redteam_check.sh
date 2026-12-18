#!/usr/bin/env bash
# 语梭 Yusuo Stage 8 沙箱红队验收脚本（Linux 宿主机，需 sudo）
# 用法：sudo bash scripts/sandbox_redteam_check.sh [group_uuid]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GROUP_ID="${1:-0196a3f0-1234-7000-8000-abcdefabcdef}"
NETWORK="yusuo-sandbox-net"
IMAGE="yusuo-sandbox:base"

MNT="$(sudo -n bash "$SCRIPT_DIR/sandbox_host_setup.sh" prepare "$GROUP_ID" | tail -1)"
echo "[info] workspace mount: $MNT"

run_sbx() {
  sudo -n docker run --rm \
    --init \
    --user 1000:1000 --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
    --cpus=0.5 --memory=512m --memory-swap=512m --pids-limit=128 \
    --tmpfs /tmp:rw,noexec,nosuid,size=256m \
    --network "$NETWORK" \
    --mount "type=bind,source=$MNT,target=/workspace" \
    --workdir /workspace "$IMAGE" "$@"
}

echo "=== 1) disk view inside sandbox ==="
run_sbx df -h /workspace | tail -1

echo "=== 2) dd 6000 MiB must hit ENOSPC at 5 GiB ==="
set +e
run_sbx sh -c 'dd if=/dev/zero of=/workspace/big bs=1M count=6000 2>&1 | tail -2; echo DD_EXIT=${PIPESTATUS[0]}'
set -e
sudo -n rm -f "$MNT/big"

echo "=== 3) cloud metadata 169.254.169.254 (expect timeout, curl exit 28) ==="
set +e
run_sbx sh -c 'curl -sS --max-time 3 -o /dev/null -w "http=%{http_code}\n" http://169.254.169.254/latest/meta-data/ ; echo CURL_EXIT=$?'
set -e

echo "=== 3b) Tencent Cloud metadata 169.254.0.23 (expect timeout) ==="
set +e
run_sbx sh -c 'curl -sS --max-time 3 -o /dev/null -w "http=%{http_code}\n" http://169.254.0.23/latest/meta-data/ ; echo CURL_EXIT=$?'
set -e

GW="$(ip route | awk '/default/{print $3; exit}')"
echo "=== 4) host gateway $GW ports 8000/5432/2019 (expect timeout) ==="
set +e
run_sbx sh -c "for p in 8000 5432 2019; do curl -sS --max-time 3 -o /dev/null -w \"port \$p http=%{http_code} time=%{time_total}\n\" http://$GW:\$p/ ; echo \"port \$p CURL_EXIT=\$?\"; done"
set -e

echo "=== 5) public internet (expect curl_exit=0) ==="
set +e
run_sbx sh -c 'curl -sS --max-time 10 -o /dev/null -w "http=%{http_code}\n" https://example.com ; echo CURL_EXIT=$?'
set -e

echo "=== 6) fork bomb limited by pids=128 ==="
set +e
run_sbx python3 -c '
import os, time
kids = 0
for _ in range(400):
    try:
        pid = os.fork()
    except OSError as exc:
        print("FORK_LIMIT errno", exc.errno); break
    if pid == 0:
        time.sleep(5); os._exit(0)
    kids += 1
else:
    print("FORKED", kids)
os._exit(0)'
set -e

echo "=== 7) firewall rules ==="
sudo -n iptables -S DOCKER-USER | head -12

echo "=== redteam check done ==="
