//! 模块职责: 本地持久化存储子模块（SQLite WAL + FTS5 全文检索 + 本地媒体 LRU 缓存）。

pub mod lru_cache;
pub mod sqlite;
