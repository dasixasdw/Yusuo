/**
 * 模块职责: Tauri v2 桌面端与移动端统一前端启动入口。
 * 关键依赖: createCoreBridge, YusuoAppShell, app.css。
 */

import "./styles/app.css";

import { createCoreBridge } from "./bridge/core-bridge";
import { YusuoAppShell } from "./ui/app-shell";

const rootEl = document.querySelector<HTMLElement>("#app");
if (rootEl) {
  const bridge = createCoreBridge();
  const shell = new YusuoAppShell(rootEl, bridge);
  void shell.mount();
}
