//! 语梭 Yusuo 桌面端可执行入口（Windows 发行版隐藏控制台黑框）。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    yusuo_client_lib::run();
}
