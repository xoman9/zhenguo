zhenguo 0.2.248 R3（黃豆 catalog：Windows/Android 分流）
====================================================
來源：使用者提供的 R2 中文檔名線上包，原生 ARM64 SO 雜湊完全不變。
GitLab 只使用 xoman9/zhenguo，不更動 xoman9/oktv。

錯誤原因（R2）
------------
黃豆和其他站源在 Windows Python 中呼叫 Android ARM64 .so，R2 直接阻止載入並顯示
「此接口需要 Android ARM64，不能在 Windows 使用 .so」。
這是不同 OS/CPU 的二進位相容性問題，不是黃豆 catalog API 回傳錯誤。

R3 修改
-------
1. 55 個中文名 py 維持原始 native catalog/detail/resolve/分類/頁面/授權邏輯。
2. 在真正 Android ARM64 的 Python 執行時，維持原生下載 + SHA-256 驗證 + ctypes.CDLL。
3. Windows / 非 ARM64 Python 不再嘗試載入 .so，改用 *可選* 本機 ADB 轉發到
   Android ARM64 的 bridge。Bridge 原生程式仍在 Android 上執行，Windows 只送 JSON。
4. bridge 只監聽 Android 127.0.0.1:39128，拒絕任意初始化及未知 action。
5. 依照先前要求移除花果、網果站源；不修改其他 55 站名稱與原生 source 編碼。
6. zhenguo.json 的站源 Python api 新增 ?v=0248-r3-bridge 用於避開快取。
7. 原來的兩個 ARM64 .so 全部保持原檔、原雜湊；沒有 Windows DLL。

方法 A：直接用 ARM64 Android APP（建議）
--------------------------------------
在 Android ARM64 上使用 PythonLoader 匯入
https://gitlab.com/xoman9/zhenguo/-/raw/main/zhenguo.json?v=0.2.248-r3-bridge
程式將直接載入 Android 原生核心，不需橋接。
請注意：『播放器在 Android』不代表『Python 站源在 Android 執行』。
若 PythonLoader 實際在 Windows/PC，仍需方法 B。

方法 B：Windows PythonLoader + 真正 ARM64 Android（USB/ADB 橋接）
--------------------------------------------------------------
需要：一台可使用 Android ARM64 Termux Python 的實機、Windows adb、USB 偵錯。

1. 將 R3 ZIP 解壓到 Android Termux 可讀的位置（例如 Termux $HOME/zhenguo），
   包含 py/ 和 tools/、native/。
2. Android Termux 執行：pkg install python
3. 在 Termux 解壓後的目錄執行：python tools/zhenguo_android_bridge.py
   服務僅在 Android 127.0.0.1:39128 上運行，首次呼叫會下載並驗證兩個 .so。
4. Windows USB 連上 Android，確認 adb devices 能看到授權的實機。
5. Windows 命令列執行：adb forward tcp:39128 tcp:39128
6. Windows PythonLoader 載入上方 R3 JSON，會自動使用 127.0.0.1:39128 的
   Android 原生 bridge；Windows 不必也不能直接載入 ARM64 .so。
   Windows 端檢查：curl http://127.0.0.1:39128/health

未完成橋接步驟時，R3 會顯示明確的 ADB/bridge 連線訊息，這是預期結果。
若程式在 Android x86 模擬器上執行，也不能直接載入這兩個 ARM64 .so。

上傳
----
Windows 解壓後執行 upload_gitlab_zhenguo.bat，等待 [VERIFIED]、[SUCCESS]。
僅操作 GitLab 專案 xoman9/zhenguo，且上傳後才可由原始 raw URL 讀到新程式。
不代表已透過 Android 真機完成 catalog、detail、resolve 測試。

限制
----
- Native ARM64 .so 是 APK 專屬介面，是否能在 Android/Termux Python 環境成功
  initialize/catalog，需要實機確認，無法用本機 Linux/Windows 驗證。
- Android 版本、App linker namespace 與執行目錄權限可能導致 dlopen 失敗；
  屆時應保留完整 Android 錯誤以排查，不能以 Windows 測試通過代替實機確認。
- 本包不修改 APK、不繞過授權/DRM、不以試看片段替代正片。
