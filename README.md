# nemesiis-check

檢查 Windows IIS 主機有沒有修補 **NemesIIS（CVE-2026-142748）** 和 **CVE-2026-105519**（IIS，12/10 公布）、有沒有被入侵的跡象。不修改主機，只寫自己的結果資料夾。

## 怎麼用

1. 下載 `Find-NemesIISTraces.ps1`（用下載的檔案，不要複製貼上內容），放到主機上**網站目錄以外**、本機磁碟的資料夾，例如 `C:\IR`。
2. 用「**以系統管理員身分執行**」開 PowerShell，執行：

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\IR\Find-NemesIISTraces.ps1 -CollectEvidence
   ```

3. 跑完會產生結果資料夾 `C:\IR\NemesIIS_<主機名>_<時間>`，先看裡面的 `00_摘要.txt`。

適用 Windows Server 2016／2019／2022（Server 2025 只查得了 CVE-2026-105519 的修補），用系統內建的 Windows PowerShell 5.1。

## 結果怎麼看

| 摘要寫的 | 要做的事 |
|---|---|
| 入侵跡象有**紅** | 立刻通報資安窗口。不要刪檔、不要重開機，保留結果資料夾。 |
| 入侵跡象有**黃** | 逐項看，多半是佈署或正常維運；判斷不了的交給資安窗口。 |
| 修補「有問題」或「無法完全確認」 | 12/8 的 .NET Framework 更新和 12/10 的 Windows 緊急更新都要裝，裝完重開機（Server 2025 Azure Edition 的 hotpatch 不必重開機；要裝哪個，見詳細說明的「修好的版本」）。有紅色時先通報，重開機的時間和資安窗口一起決定。 |
| 摘要列出符合 CVE-2026-105519 前提的應用程式 | 修補前，這些網站沒登入的人可能打得開：這台的修補要確認。這份清單看的是設定，修補之後也會列出。 |

沒有紅黃不等於沒被入侵：摘要最後的「資料範圍與缺口」會列出沒查到的部分。

## 注意

- 結果資料夾裡有內部 IP、帳號、指令內容，是機敏資料，不要上傳到外部服務。
- 防毒或 EDR 可能會攔這支腳本（裡面有攻擊特徵的字樣）。
- 畫面出現紅字並停下時，照畫面的說明處理（例如換個資料夾，或加 `-OutputDir C:\IR\結果` 指定位置）。
- 內部的弱點掃描也會送出攻擊請求，IIS log 會出現紅色項目：判讀時對照掃描的來源 IP 和時間。

## 跑完之後：保全事件紀錄

`-CollectEvidence` 會複製 IIS log 和可疑的檔案，**不會複製事件紀錄**，而事件紀錄會被新的紀錄蓋掉。跑完後，在同一個 PowerShell 視窗執行（路徑換成這次的結果資料夾）：

```powershell
cd C:\IR\NemesIIS_<主機名>_<時間>
mkdir evtx
wevtutil epl Security evtx\Security.evtx
wevtutil epl System evtx\System.evtx
wevtutil epl Application evtx\Application.evtx
wevtutil epl "Windows PowerShell" evtx\WindowsPowerShell.evtx
wevtutil epl Microsoft-Windows-PowerShell/Operational evtx\PowerShell-Operational.evtx
```

要放在結果資料夾裡：只有它的權限限定系統管理員。

---

檢查了哪些項目、所有參數、結果的細節、修好的版本號：見[詳細說明](DETAILS.md)。
