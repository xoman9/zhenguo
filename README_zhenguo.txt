Zhenguo 0.2.248 R5 — 移除黃豆／進入頻道自動解析分類
====================================================

本版以 R4 固定網址包為基底，線上包 55 個站源改為 54 個：
- zhenguo_huangdou / huangdou / py/黃豆.py 完全移除（不再上傳該站源）。
- 保留黃果（Cloudfront）、黃果AI、黃果(Video) 三個獨立來源；不合併、不替換。
- 原始 Android ARM64 libduanju_core.so、libc++_shared.so 完全不動。

分類改進
--------
原 R4 必須手動按「分類查詢／診斷」才會取得分類，造成站源首頁常只見「全部片庫」。
R5 進入每個頻道 homeContent 時自動嘗試：
  1. 原生 action=categories（source 為目前頻道）
  2. 若無分類則讀 catalog 第 1 頁可能提供的 categories/types/genres 等分類中繼資料
  3. 只儲存帶有原生分類 ID + 名稱的分類，依頻道分檔快取
  4. 對應分類 ID 原樣傳回 catalog(category=ID) 取得實際影片
支援類別多層回應與不同欄位名稱，也避免把一般影片清單當分類。
無分類功能或查詢失敗時，保留「全部片庫」及診斷入口，不會擅自亂套其他頻道分類。
快取中已有分類時立即顯示，24 小時後可再檢查；無分類時每 10 分鐘最多重試一次。
進入「分類查詢／診斷」可繼續手動診斷；分類更新後重新進站即可顯示。

分類資料現況
--------
原始 native .so 可離線確認部分 fetchXxxCategories 函式名稱，但不能據此證明
每個分類 ID 或其實際線上回應。category_parsing_report_R5.csv/.json 列出
54 個頻道、來源代碼及原生分類函式線索，狀態明確標註「需 Android 實機確認」。
本環境不能直接執行 Android ARM64 .so，故未提供虛假的原生分類 ID 清單。
若你實機載入後某站仍只見「全部片庫」，表示該來源尚未提供可驗證的分類 ID，
請提供該站「分類查詢／診斷」錯誤，以便針對該站實際回應修正。
也可在 Android ARM64 64 位元 Python/Termux 中執行：
  python tools/extract_all_categories.py
依序查詢所有 54 個原生來源；結果儲存 category_exports/zhenguo_categories_all.json
及 category_exports/zhenguo_categories_all.csv，失敗的頻道會保留錯誤原因。
Windows 執行此工具時必須先啟動 Android ARM64 的橋接服務。

GitLab 上傳
--------
在 Windows 解壓後執行 upload_gitlab_zhenguo.bat，確認 [VERIFIED]、[SUCCESS]。
固定站源入口（不加版本參數）：
https://raw.githubusercontent.com/xoman9/zhenguo/main/zhenguo.json
不會更新 xoman9/oktv。

測試
--------
已離線驗證 54 個站源的 Python 語法、ZIP 內容、設定網址和原始 SO SHA-256。
原生 categories/catalog 回應及實際頻道可用性仍需 Android 實機測試。
