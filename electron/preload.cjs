// 控制台窗口预加载脚本：只向页面暴露接收新标签页地址与关闭窗口两个能力。
const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("tracepiConsole", {
  onOpen(listener) {
    if (typeof listener !== "function") return () => {};
    const handler = (_event, url) => {
      if (typeof url === "string") listener(url);
    };
    ipcRenderer.on("tracepi-panel:open", handler);
    return () => ipcRenderer.removeListener("tracepi-panel:open", handler);
  },
  closeWindow() {
    ipcRenderer.send("tracepi-panel:close-window");
  },
});
