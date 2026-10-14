Zhenguo 0.2.248 R4：修正 Android linux/armv8 判斷
====================================================
來源：使用者提供的 R3；55 站、原生分類/播放介面與 ARM64 SO 均維持原樣。
僅修改 xoman9/zhenguo 的上傳內容；不操作 xoman9/oktv。

錯誤原因
--------
R3 的 _is_android_arm64() 僅接受 aarch64/arm64/arm64-v8a，沒有接受 armv8。
你的錯誤訊息是 linux/armv8，R3 因此嘗試 127.0.0.1:39128 橋接；
但沒有橋接服務在該埠監聽，出現連線失敗。

重要：armv8 表示 CPU 架構，不保證 Python 是 64 位元程序。
本版使用 ctypes.sizeof(c_void_p)*8 分辨 32 或 64 位元，且對 Android
上報 sys.platform=linux 的 Python 使用 /system/bin/getprop / linker 的標記。

R4 行為
-------
1. Android + armv8 + Python 64 位元 -> 直接使用 Android ARM64 SO，沒有橋接。
2. Android + armv8 + Python 32 位元 -> 不能直接載入 64 位元 SO。
   會提示需 64 位元播放器/PythonLoader，並可選擇同機 64 位元 Termux bridge。
3. 不是 Android 的 Windows/Linux -> 保留原本可選的 bridge。
4. 在 Android 同機使用 64 位元 Termux bridge 不需要 Windows adb forward。
5. 不改動 libduanju_core.so / libc++_shared.so 的任何位元組。
6. 站源 API 網址改為 ?v=0248-r4-armv8-bitness 迴避舊版快取。
7. 無權限繞過、無 DRM 修改。

上傳方式
--------
解壓後在 Windows 執行 upload_gitlab_zhenguo.bat。
確認 [VERIFIED] 和 [SUCCESS] 後在 OK影視/TVBox 重新載入：
https://gitlab.com/xoman9/zhenguo/-/raw/main/zhenguo.json?v=0.2.248-r4-armv8-bitness

測試說明
--------
本地已測試 Python 語法、55 站設定、SO hash、Android armv8 32/64 位元分流。
但不能在此環境實際使用 Android 服務或進行黃豆原生 catalog 實機測試。
如果下一個錯誤是 dlopen、permission denied 或原生 initialize 錯誤，
代表平台檢查已通過；需針對新錯誤與 Android/Python 實際 ABI 進一步修正。
