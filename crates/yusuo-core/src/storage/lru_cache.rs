//! 模块职责: 管理客户端本地媒体磁盘 LRU 缓存（桌面默认 5 GiB / 移动默认 1 GiB，自动淘汰最久未访问文件）。
//! 关键依赖: LocalStore, sha2, std::fs。
//! 安全不变量: 缓存文件名统一经 SHA-256 归一化，彻底免疫路径穿越攻击。
//! 运维关联: 保障移动端不撑爆手机存储、桌面端长期运行自动控盘。

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::error::CoreResult;
use crate::models::LruCacheStats;
use crate::storage::sqlite::LocalStore;

/// 本地磁盘媒体 LRU 缓存管理器。
#[derive(Clone)]
pub struct MediaLruCache {
    root_dir: PathBuf,
    cap_bytes: u64,
    store: LocalStore,
}

impl MediaLruCache {
    /// 创建并初始化本地媒体缓存目录。
    pub fn new(root_dir: PathBuf, cap_bytes: u64, store: LocalStore) -> CoreResult<Self> {
        std::fs::create_dir_all(&root_dir)?;
        Ok(Self {
            root_dir,
            cap_bytes: cap_bytes.max(1024 * 1024),
            store,
        })
    }

    /// 将任意逻辑 object_id 哈希为安全的扁平磁盘文件名，防止路径穿越。
    fn safe_blob_path(&self, object_id: &str) -> PathBuf {
        let digest = hex::encode(Sha256::digest(object_id.as_bytes()));
        self.root_dir.join(format!("{digest}.blob"))
    }

    /// 写入媒体字节块并触发 LRU 自动淘汰，使磁盘总占用严格收敛在 cap_bytes 以内。
    pub fn put_bytes(&self, object_id: &str, bytes: &[u8]) -> CoreResult<PathBuf> {
        let target = self.safe_blob_path(object_id);
        let tmp = self
            .root_dir
            .join(format!(".tmp_{}", uuid::Uuid::now_v7().simple()));
        std::fs::write(&tmp, bytes)?;
        std::fs::rename(&tmp, &target)?;

        let path_str = target.to_string_lossy().to_string();
        let evicted = self.store.record_cache_entry_and_evict(
            object_id,
            &path_str,
            bytes.len() as u64,
            self.cap_bytes,
        )?;
        for old_path in evicted {
            let _ = std::fs::remove_file(Path::new(&old_path));
        }
        Ok(target)
    }

    /// 查询缓存命中并刷新最近访问时间；未命中或文件已缺失时返回 None。
    pub fn get_path(&self, object_id: &str) -> CoreResult<Option<PathBuf>> {
        if let Some(path_str) = self.store.touch_cache_entry(object_id)? {
            let candidate = PathBuf::from(&path_str);
            if candidate.is_file() {
                return Ok(Some(candidate));
            }
        }
        Ok(None)
    }

    /// 读取缓存对象的完整字节（命中时刷新最近访问时间）；未命中或文件缺失返回 None。
    pub fn read_bytes(&self, object_id: &str) -> CoreResult<Option<Vec<u8>>> {
        match self.get_path(object_id)? {
            Some(path) => Ok(Some(std::fs::read(path)?)),
            None => Ok(None),
        }
    }

    /// 删除单个缓存对象（索引与磁盘文件），返回是否确实存在过。
    pub fn remove(&self, object_id: &str) -> CoreResult<bool> {
        match self.store.remove_cache_entry(object_id)? {
            Some(path) => {
                let _ = std::fs::remove_file(Path::new(&path));
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// 返回当前本地 LRU 缓存统计信息。
    pub fn stats(&self) -> CoreResult<LruCacheStats> {
        let (used_bytes, item_count) = self.store.media_cache_usage()?;
        Ok(LruCacheStats {
            cap_bytes: self.cap_bytes,
            used_bytes,
            item_count,
        })
    }

    /// 一键清空全部本地媒体缓存并释放磁盘空间。
    pub fn clear_all(&self) -> CoreResult<usize> {
        let paths = self.store.clear_media_cache_entries()?;
        let count = paths.len();
        for p in paths {
            let _ = std::fs::remove_file(Path::new(&p));
        }
        Ok(count)
    }
}
