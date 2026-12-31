# PDF 字型

ReportLab 只能內嵌靜態 TrueType 字型，因此由 [Noto Sans TC](https://github.com/google/fonts/tree/main/ofl/notosanstc) 可變字型轉出，授權為 SIL Open Font License（見 `OFL.txt`）。

- `NotoSansTC-Regular.ttf`：粗細 400，保留全部字元，用於來自日誌的文字。
- `NotoSansTC-Bold-Common.ttf`：粗細 700，只含 Big5 常用字與拉丁字母，用於標題與數字。

兩者都以 fontTools 的 `instancer` 與 `subset` 移除排版表與提示資料，以縮小檔案。字型沒有的字元（例如表情符號）在 PDF 中不會顯示，CSV 則保留原文。
