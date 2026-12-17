"""
模块职责: 生成符合 RFC 9562 规范、同毫秒严格单调递增的时间有序 UUIDv7 主键。
关键依赖: 标准库 os.urandom / time / threading / uuid（零外部依赖）。
安全不变量: 使用 os.urandom 填充随机位，避免主键可预测枚举。
运维关联: 所有高频写入表（users/messages/attachments/audit_logs）统一使用 UUIDv7 降低 PG B-Tree 页分裂。
"""

from __future__ import annotations

import os
import threading
import time
import uuid

_LOCK = threading.Lock()
_last_ts_ms = 0
_last_seq = 0

# INVARIANT: RFC 9562 rand_a 为 12-bit 单调序列号，单毫秒最多支持 4096 个有序 ID
_MAX_SEQ = 0x0FFF


def new_uuid7() -> uuid.UUID:
    """生成时间有序、同毫秒内单调递增的 RFC 9562 UUIDv7。

    Returns:
        version=7、variant=RFC_4122 的 ``uuid.UUID`` 对象。
    """
    global _last_ts_ms, _last_seq

    with _LOCK:
        now_ms = time.time_ns() // 1_000_000
        if now_ms > _last_ts_ms:
            _last_ts_ms = now_ms
            # 同毫秒首条使用随机起始低位，避免低并发下序列段全 0
            _last_seq = int.from_bytes(os.urandom(2), "big") & 0x03FF
        else:
            # WHY: 防止时钟回拨或高并发同毫秒写入破坏 B-Tree 顺序性
            _last_seq += 1
            if _last_seq > _MAX_SEQ:
                _last_ts_ms += 1
                _last_seq = 0

        ts_ms = _last_ts_ms
        seq = _last_seq

    rand_b = int.from_bytes(os.urandom(8), "big") & ((1 << 62) - 1)

    # 48-bit unix_ts_ms | 4-bit version(0111) | 12-bit seq | 2-bit variant(10) | 62-bit rand_b
    value = (ts_ms << 80) | (0x7 << 76) | (seq << 64) | (0x2 << 62) | rand_b
    return uuid.UUID(int=value)
