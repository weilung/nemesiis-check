# nemesiis-check 詳細說明

怎麼跑、結果先怎麼處理，看 [README](README.md)。這份是其他細節。

NemesIIS 是 ASP.NET（.NET Framework）的遠端程式碼執行漏洞：攻擊者不用登入，在網址裡塞特殊字元，就能讓主機編譯並執行他的程式。微軟 2026-12-08 釋出修補，隔天起就被大規模利用。修補只能擋住之後的攻擊，修補前有沒有被打進來，要另外查：這個工具就是查這件事。

## 版本

**1.6 版**。偵測規則用假資料測過（`tests/`），也在一台 Windows Server 2019（十多個 IIS 站台、有開 4688 稽核）實機跑過。

- 1.1：修正第一次實跑的誤報（`cmd.ExecuteNonQuery()`、Windows Update 換掉的系統檔、ASP.NET Core Module 的 `where.exe dotnet.exe`、RDLC 報表編譯、監控工具的 `-EncodedCommand`、佈署造成的大量檔案變更）。
- 1.2、1.3：依跨模型審查修正漏報與誤報（例如中文搜尋的彎引號、網站目錄裡的攻擊輸出檔、事件筆數上限、被換掉的 IIS 模組、過寬的排除條件）。
- 1.4：結果資料夾不放在網站目錄裡、不和上一次的結果混在一起、權限只給管理員；匯出時遮掉帳密；修補沒有驗證到就不說「沒問題」；HTTPERR 區分被擋下與可能已送到網站；修正從 PowerShell 7 啟動時簽章檢查失效的問題。
- 1.5：修補要有證據才說「已確認」、32 位元 IIS 模組、事件裡的網路路徑不去讀、Base64 指令與 session ID 也遮、程序 ID 重複使用造成的誤報。
- 1.6：結果資料夾的權限設不成功就不執行、不沿用別人預先建好的資料夾；修補時間只認這次修補的 KB、「開機時完成安裝」要有緊接開機的紀錄；網址裡的寫檔與解 Base64 程式碼字樣列紅；`inetpub\wwwroot` 底下的佈署不再逐檔列黃；自家「NemesIIS 公告」這類網址不再列紅；w3wp 啟動 Program Files 這類位置的程式改列黃（Windows 系統資料夾、可疑位置的程式仍是紅）；網路路徑上的服務、模組不去讀。

## 腳本做什麼、不做什麼

- **只寫結果資料夾。** 腳本不修改主機的設定或其他檔案。執行本身仍會留下痕跡：程序建立與 PowerShell 的事件紀錄、讀檔時更新的「最後存取時間」；檢查數位簽章時，Windows 可能連網下載憑證資訊並寫進它的快取；IIS 的網站目錄、log 位置設在網路路徑上時，會連線到那台主機。服務、IIS 全域模組、web.config 的 `tempDirectory` 在網路路徑上的不去讀（去讀會用你的身分連過去），只列出來。
- **結果資料夾是機敏資料。** 裡面可能有內部 IP、帳號名稱、指令內容。腳本會把資料夾權限設成只有 SYSTEM、Administrators 和執行的人能存取（設不成功就不執行），匯出時也會遮掉看起來像帳密的值（例如 `password=`、`token=`），但遮不到的寫法一定有。不要上傳到外部服務，也不要 commit（`.gitignore` 只排除預設名稱 `NemesIIS_*` 和 `tests/out`；用 `-OutputDir` 指到 repo 裡的其他位置時，請自己放到版本控制以外）。

## 需求

- Windows Server 2016／2019／2022（2012／2012 R2 沒有修補，腳本會在摘要的「修補」那段列出）
- Windows PowerShell 5.1，64 位元，**以系統管理員身分執行**（從 PowerShell 7 用 `powershell.exe` 啟動也可以）
- 檔案必須維持 UTF-8 with BOM（PS 5.1 讀中文需要）：請用下載或複製的檔案本身，不要把內容貼進主控台或編輯器

## 放在哪裡、參數

把 `Find-NemesIISTraces.ps1` 放在主機上**網站目錄以外**、本機 NTFS 磁碟的資料夾（例如 `C:\IR`）。最好是只有系統管理員能寫入的資料夾：Windows Server 上，`C:\` 底下新建的資料夾，一般使用者也能在裡面新增檔案和子資料夾。

| 參數 | 用途 |
|---|---|
| `-Since 2026-11-25` | 從哪一天開始收集（預設 2026-12-01）。攻擊程式 12/8 公開，12/8 之後的項目會用較寬的標準標黃 |
| `-CollectEvidence` | 另外把期間內的 IIS log、HTTPERR log、命中的檔案原封不動複製到結果資料夾的 `evidence\`，先保全起來 |
| `-OutputDir D:\IR\host1` | 結果放哪裡（預設在腳本旁邊建立 `NemesIIS_<主機名>_<時間>`）。必須是還不存在或空的資料夾；上層資料夾（例如 `D:\IR`）不存在時會一起建立 |
| `-ExtraW3CLogDir`、`-ExtraHttpErrDir` | 額外要掃的 log 資料夾（例如搬走的舊 log） |

### 結果資料夾的限制

不符合時腳本不執行（結束碼 3），照畫面上的說明換位置即可：

- **不能在網站目錄裡**（IIS 站台的實體路徑底下，或資料夾本身、上層有 `web.config`）。否則摘要與 CSV 可能從網址讀到；`-CollectEvidence` 複製的 webshell 副本（`.aspx`）甚至會被 IIS 當成網頁執行。
- **讀不到 IIS 的站台設定時**（例如 web farm 的共用設定放在網路上、你的帳號讀不到），腳本不知道網站目錄在哪裡：用預設位置就不執行，要用 `-OutputDir` 指定一個你確定不在任何網站目錄裡的資料夾。這時腳本照樣執行，但會先用紅字提醒。
- **必須是新的或空的資料夾**，不和上一次的結果混在一起。重跑時不加 `-OutputDir` 就好，每次會建新的資料夾（同名的已經存在就加序號）。用 `-OutputDir` 指定現成的空資料夾時，它的擁有者必須是系統管理員或你自己（別人預先建好的不用）。
- **權限要設得成功**：設不成功（多半是網路磁碟、FAT 格式的隨身碟）就不執行，請改用本機 NTFS 磁碟上的資料夾。

### `-CollectEvidence` 複製什麼

有期間內紀錄的 IIS log 與 HTTPERR log、可疑位置（`C:\Windows\Temp` 等）裡列紅黃的檔、網站目錄裡列紅黃的檔（同一分鐘大量變更、當成佈署的不複製；但其中內容有 webshell 特徵、列紅的照樣複製）、Temporary ASP.NET Files 裡列紅黃的編譯產物。

- 複製的是原始內容：IIS log 裡網址的帳密、token **不會遮掉**。
- 超過 100 MB 的非 log 檔不複製；結果資料夾所在的磁碟要有複製量兩倍的剩餘空間，不夠就整批不複製（網路路徑查不到剩餘空間，照樣複製；掛載在資料夾上的磁碟，查到的是上層磁碟的空間）。
- 每個檔的來源、複本的 SHA256 與結果（成功、失敗、來源已不存在、讀不到來源、沒有複製的原因）都列在 `10_證據清單.csv`。
- **事件紀錄沒有整份複製**，只把符合條件的事件寫進 `07_事件紀錄.csv`。要保全整份事件紀錄，照 [README](README.md) 最下面的指令匯出。

### 結束碼

`0` 修補已確認、也沒有紅黃；`1` 只有黃，或修補有問題、無法確認；`2` 入侵跡象有紅；`3` 沒有執行或沒有完成（不是系統管理員、不是 64 位元、結果資料夾不能用、摘要寫不進去）。

## 查什麼

| # | 項目 | 內容 |
|---|---|---|
| 1 | 修補狀態 | `System.Web.dll` 版本、上次開機、待重開機、更新安裝紀錄、w3wp 是否在更新**之後**才啟動 |
| 2 | IIS 設定 | 站台、集區、log 位置、全域模組（IIS 後門常用）、web.config 是否被改過 |
| 3 | IIS log | Unicode 引號與換行字元、網址裡的 VB 程式碼片段與寫檔、解 Base64 這類程式碼字樣、指向 WinSxS、`/.../`、讀回攻擊輸出檔、已知攻擊 IP |
| 4 | HTTPERR log | 被 HTTP.sys 擋下的攻擊請求（編碼與解碼後兩種寫法） |
| 5 | Temporary ASP.NET Files | 攻擊程式碼編譯後留下的 DLL 與 `.compiled` 檔 |
| 6 | 檔案 | 已知攻擊留下的檔案（`C:\Windows\Temp\o_*.txt` 等）、網站目錄新增或修改的程式檔與 webshell 特徵 |
| 7 | 事件紀錄 | ASP.NET 錯誤、w3wp 當掉、w3wp 啟動的程式（要有 4688 或 Sysmon）、PowerShell 命令列、Defender、新服務、新帳號、紀錄被清除 |
| 8 | 持續性 | 排程、服務、Run 機碼、啟動資料夾、WMI 訂閱、本機帳號、Administrators、Defender 排除 |
| 9 | 現況 | w3wp 底下的程式、從可疑位置執行的程式、連線、DNS 快取 |

## 結果怎麼看

先看 `00_摘要.txt`。它分兩段：

**修補**分三種結果：

- **已確認**：`System.Web.dll` 都不低於修好的版本、沒有等待重開機，執行中的 w3wp 也都是裝好更新之後才啟動。
- **有問題**：代表「還會被打」，不等於「已經被打」。盡快修補並重開機；重開機會清掉執行中的程式、連線這類只在記憶體裡的痕跡，所以重開機前先加 `-CollectEvidence` 跑一次。**入侵跡象同時有紅色時，以保全為先**：先通報，什麼時候重開機、回收集區，和資安窗口一起決定。`-CollectEvidence` 只複製檔案，不含記憶體內容；需要記憶體鑑識的，請資安窗口處理。
- **無法完全確認**：例如找不到這次修補的安裝紀錄（只找到其他 .NET 更新）、這版 Windows 不在對照表裡、檔案已是修好的版本但還有更新在等重開機、讀不到執行中的 w3wp。摘要會列出原因；對照 MSRC 確認不了，就當作沒補好處理。

**入侵跡象**：

- **紅＝強烈跡象。** 立刻通報資安窗口（公務機關知悉資安事件後 1 小時內要通報）。不要刪檔、不要清 `Temporary ASP.NET Files`、不要重開機或回收集區，保留結果資料夾。
- **黃＝需人工判讀。** 多數會是佈署或正常維運，對照佈署日期看；判讀不了的交給資安窗口。同一分鐘一起變更 10 個檔以上的會當成佈署，每個網站彙總成一行，請對照佈署紀錄確認（批次裡的 DLL／EXE 有算雜湊，可以和佈署的版本比對）。
- **IIS log 讀回攻擊輸出檔得到 200**：攻擊指令很可能有執行；但網站若把所有網址都導到同一頁，200 也可能只是一般頁面，請確認網站目錄裡有沒有那個檔、回應大小（`sc-bytes`）。
- **HTTPERR**：多數是 HTTP.sys 直接擋下、沒有送到網站的請求；`s-reason` 是 `Connection_Abandoned_By_AppPool`、`Connection_Dropped` 這類的，表示請求已交給網站後才中斷，**可能已經執行**，CSV 的 `ToApp` 欄會標「可能已送到網站」。
- **沒有紅黃，不等於沒被入侵。** 摘要的「資料範圍與缺口」會列出查不到的部分：例如沒開 4688 稽核就看不到 w3wp 啟動過什麼程式，有些攻擊程式整段在 w3wp 裡執行、不開新程式，log 也可能已經輪替。腳本也只列 w3wp 直接啟動的程式，它們再啟動的程式要另外查。這部分要靠 EDR。

IIS log 的時間是 **UTC**，台灣時間要加 8 小時。

## 修好的版本

`System.Web.dll` 不低於下表、沒有等待重開機，**而且執行中的 w3wp 都是裝好更新之後才啟動**，才算補好（裝好後重開機最保險）。修補在「.NET Framework 12 月安全更新」，在 Server 2019／2022 上和 Windows 累積更新是分開的兩個更新。

| 主機 | .NET | 修補 | `System.Web.dll` 至少 |
|---|---|---|---|
| Server 2019 | 4.8 | KB5137289 | 4.8.4813.0 |
| Server 2019 | 4.6.2～4.7.2 | KB5137290 | 4.7.4152.0 |
| Server 2022 | 4.8 | KB5137287 | 4.8.4813.0 |
| Server 2022 | 4.8.1 | KB5137284 | 4.8.9366.0 |
| Server 2016 | 4.8 | KB5137295 | 4.8.4813.0 |
| Server 2016 | 4.6.2～4.7.2 | KB5134786（Windows 累積更新） | 4.7.4152.0 |
| Server 2012／2012 R2 | — | 沒有修補 | 只能隔離、搬遷 |

這張表來自第三方整理（nemesiis.org），以 MSRC 的 CVE-2026-142748 頁面為準。

同一天公布的 iis2bleed（CVE-2026-145705，HTTP.sys）可能讀出 `web.config`，它的修補在 **Windows 累積更新**。兩個更新都要裝。

## 測試

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Invoke-Tests.ps1
```

用假的 IIS log 與 HTTPERR log 驗證偵測規則，不需要 IIS 或系統管理員。假資料只模仿公開報告裡的特徵，不是可用的攻擊字串。

注意：測試會用你目前的身分把整支腳本在這台電腦上跑一次（`-AllowNonAdmin` 只是允許不是系統管理員也能跑，不會降低權限；整支跑一次也順便確認各段在這台不會出錯），結果放在 `tests\out`，裡面會有這台電腦的程序、事件與設定資訊；這個資料夾已列入 `.gitignore`，不要另外分享。

## 資料來源

規則與 IOC 整理自 2026-12-09～10 的公開資料，仍在更新：

- [Searchlight Cyber：NemesIIS write-up](https://www.slcyber.io/research/nemesiis-writeup)
- [Huntress：Exploitation of NemesIIS](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)
- [Field Effect：Mass exploitation of NemesIIS](https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748)
- [Spectrum Security：Can I Detect NemesIIS?](https://www.spectrum.security/blog/can-i-detect-nemesiis)
- [Beazley Security Labs：BSL-A1259](https://labs.beazley.security/advisories/BSL-A1259)
- [Binary Defense：NemesIIS and iis2bleed](https://binarydefense.com/resources/blog/nemesiis-cve-2026-142748-remote-code-execution-in-classic-asp-net-on-iis)
- [Qualys：patch, restart, hunt](https://blog.qualys.com/vulnerabilities-threat-research/2026/12/09/nemesiis-cve-2026-142748-find-and-fix-exploited-asp-net-servers-now)
- [nemesiis.org：fixed builds](https://nemesiis.org/)
