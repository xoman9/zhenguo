zhenguo 0.2.248 獨立線上包（中文檔名 R2）
===================================
來源 APK：zhenguojian-0.2.248_128MiB_MergeNo50_arm64-v8a.apk
GitLab 專案：https://gitlab.com/xoman9/zhenguo
目標 JSON：https://gitlab.com/xoman9/zhenguo/-/raw/main/zhenguo.json

本包與 xoman9/oktv 完全分開，不修改原版 APK、不修改既有 oktv JSON。

檔案內容
- zhenguo.json：TVBox/Fongmi/OK影視 Python 站源清單。
- py/*.py：各頻道獨立站源（每個檔案可單獨被 TVBox Python Loader 匯入）。
- native/arm64-v8a/libduanju_core.so：從指定 APK 直接抽出的 ARM64 Go 核心。
- native/arm64-v8a/libc++_shared.so：同一 APK 抽出的必要相依 SO。
- native_manifest.json：檔案大小及 SHA-256 固定清單。
- sources_and_categories.json：二進位來源候選與分類驗證狀態。
- apk_category_terms.json：APK 字串池可辨認的分類詞與二進位位址（不是分類 ID）。
- native_functions.txt：APK 內 Go Downloader 方法名稱證據。
- upload_gitlab_zhenguo.bat / .py：推送 GitLab 並核對全部遠端檔案的 Git object ID。
- tools/check_apk_core.py：對指定 APK 重驗 SO 雜湊。

安裝（Windows 10）
1. 確定 Git、Python 3 已安裝，以及你有 xoman9/zhenguo 的推送權限。
2. 解壓縮全部檔案到同一目錄。
3. 雙擊 upload_gitlab_zhenguo.bat。
4. 看見 [VERIFIED] 和 [SUCCESS] 才表示遠端部署完成。
5. 在 OK影視/Fongmi 載入：
   https://gitlab.com/xoman9/zhenguo/-/raw/main/zhenguo.json?v=0.2.248-r2-chinese
6. 先開「花果」「黃豆」「紅果」，按「分類查詢／診斷」檢查原生站源。

技術與驗證注意事項
- APK 是 Android ARM64；無法在本執行環境直接執行其 Go 原生接口。56 筆是 APK 二進位中辨識到的來源「候選」，不是 56 筆全部通過實機 catalog/播放測試。
- 每個候選是否被這個 APK 版本真正啟用，要以 Android 上 catalog PASS 為準；上個版本的「網果 wangguo」在此核心沒有來源字串，因此本包不含網果。
- 本版能靜態確認各站源名稱、部分 native fetch 函式；無法離線從二進位取得所有頻道對應的完整分類 ID。入口提供「全部片庫」＋「分類查詢／診斷」；按診斷會探測 categories/sources action。如果 categories 回傳可驗證的分類名稱及 ID，會存到 Android 私有快取並於再次進入頻道時顯示；若不支援則不會捏造分類。
- 封面和正片是否顯示：需 Android 實機測試；保留原生 TLS、會員、試看與授權，絕不以試看片段代替正片。
- 下載 SO 需 HTTPS，且通過檔案大小與 SHA-256；下載後存於 app 私有 cache/zhenguo_native_0248/，不從外部 /OKTV/native/ 直接載入舊版核心。
- 同一台裝置使用此核心的第一個站源首次載入，可能需下載約 38MB 核心及 1.3MB libc++_shared.so。
- 核心只依賴 Android 系統 liblog/libdl/libm/libc 以及提供的 libc++_shared.so；APP 其餘 FFmpeg/MPV SO 不參與 catalog/detail/resolve 的強制載入，未放入主包，避免與主 APP 內建 FFmpeg 名稱衝突。
- Java/Flutter UI 中非核心 native 功能（例如直接呼叫 MediaKit、原 APP 的登入態）未重建，無法保證原版 APP 所有播放情形完全相同。

R2 中文檔名修正
==================
- 56 個 py/*.py 檔名改為站源顯示名稱（如：紅果.py、黃豆.py、黃果AI.py、花果.py）。
- 原本僅英文品牌的站源以「站源_」標示（例如「站源_JavDB.py」），避免自創品牌中文譯名。
- zhenguo.json 的 api 已同步改為 GitLab raw 中文路徑的 URL 編碼形式。
- ext 的原生 source 代碼不變，原生分類、逐集解析、SO 及授權流程都不變。
- py_filename_map.json 是 source→中文檔名清單，GitLab 上傳會刪除 R1 舊英文檔以避免混淆。
- 部署後需重新載入 zhenguo.json?v=0.2.248-r2-chinese 以避開設定快取。
