<#
.SYNOPSIS
  用假的 IIS log 與 HTTPERR log 測試 Find-NemesIISTraces.ps1 的偵測規則。

.DESCRIPTION
  不需要 IIS，也不需要系統管理員。請用 Windows PowerShell 5.1 執行（主機上跑的就是 5.1）：
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Invoke-Tests.ps1
  結果放在 tests\out（已列入 .gitignore）。結束碼 0＝全部通過，1＝有失敗。
  假資料只模仿公開報告裡的特徵（Unicode 引號、換行字元、VB 片段、WinSxS 路徑），不是可用的攻擊字串。
#>
$ErrorActionPreference = 'Continue'
$root = Split-Path $PSScriptRoot -Parent
$target = Join-Path $root 'Find-NemesIISTraces.ps1'
$out = Join-Path $PSScriptRoot 'out'
$data = Join-Path $out 'data'
$ps = "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
# tests\out 每次執行都會刪掉重建；裡面的 run.log 有這台電腦的摘要，資料夾權限只給 SYSTEM、Administrators 和執行的人。
# 路徑一律照字面用（資料夾名稱有 [ ] 時，不照字面會被當成萬用字元，刪到別的資料夾）；
# tests\out 是連結就不刪；刪不乾淨、權限沒設好就停下，不把這台電腦的資訊寫進去
$okSids = @('S-1-5-18', 'S-1-5-32-544', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) | Select-Object -Unique
if (Test-Path -LiteralPath $out) {
    if ((Get-Item -LiteralPath $out -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        Write-Host "tests\out 是連結（$out）：不刪，請手動處理" -ForegroundColor Red; exit 1
    }
    try { Remove-Item -LiteralPath $out -Recurse -Force -ErrorAction Stop } catch { }
    if (Test-Path -LiteralPath $out) { Write-Host "tests\out 刪不乾淨（$out）：請關掉開著裡面檔案的程式再跑" -ForegroundColor Red; exit 1 }
}
$outAcl = New-Object System.Security.AccessControl.DirectorySecurity
$outAcl.SetAccessRuleProtection($true, $false)
foreach ($sid in $okSids) {
    $outAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        (New-Object System.Security.Principal.SecurityIdentifier($sid)), 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
}
[void][System.IO.Directory]::CreateDirectory($out, $outAcl)
$oa = [System.IO.Directory]::GetAccessControl($out)
$badRules = @($oa.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | Where-Object { $okSids -notcontains $_.IdentityReference.Value })
if (-not $oa.AreAccessRulesProtected -or $badRules.Count -gt 0) { Write-Host "tests\out 的權限沒有設好（$out）：停下" -ForegroundColor Red; exit 1 }
foreach ($sub in 'W3SVC99', 'HTTPERR') { [void][System.IO.Directory]::CreateDirectory((Join-Path $data $sub)) }

$script:fail = 0
function Assert-That($Condition, [string]$Name) {
    if ($Condition -is [bool] -and $Condition) { Write-Host ('通過  ' + $Name) -ForegroundColor Green }
    else { Write-Host ('失敗  ' + $Name) -ForegroundColor Red; $script:fail++ }
}

# ---- 0. 檔案格式與語法 ----
$b = [IO.File]::ReadAllBytes($target)
Assert-That ($b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF) '腳本是 UTF-8 with BOM（PS 5.1 讀中文需要）'
$errs = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($target, [ref]$null, [ref]$errs)
Assert-That ($errs.Count -eq 0) ('PowerShell {0} 語法檢查：{1} 個錯誤' -f $PSVersionTable.PSVersion, $errs.Count)

# ---- 1. 假資料 ----
$q = [char]0x201D; $q2 = [char]0x201C; $sep = [char]0x2028
# 攻擊輸出檔的檔名在執行時才組出來：腳本原文裡有完整檔名的話，PowerShell 會把這支測試記進 4104，
# 之後在同一台跑檢查就會被當成攻擊腳本（紅）
$outName = 'o_' + 'ab12cd' + '.txt'
# 檢查起點（預設 2026-12-01 本機時間）換成 UTC：log 的時間是 UTC，界線前後各放一筆
$edge = ([datetime]'2026-12-01').ToUniversalTime()
$before = $edge.AddSeconds(-1).ToString('yyyy-MM-dd HH:mm:ss')
$after = $edge.AddSeconds(1).ToString('yyyy-MM-dd HH:mm:ss')
$w3c = @(
    '#Software: Microsoft Internet Information Services 10.0',
    '#Version: 1.0',
    '#Date: 2026-12-09 00:00:01',
    '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken',
    '2026-11-20 01:00:00 10.0.0.5 GET /Windows/WinSxS/old/default.aspx - 443 - 10.9.9.9 - - 404 0 2 5',
    '2026-12-09 01:00:00 10.0.0.5 GET /app/page.aspx - 443 - 10.1.2.3 Mozilla/5.0+(Windows+NT+10.0) - 200 0 0 120',
    ('2026-12-09 01:00:01 10.0.0.5 GET /WebResource.axd d=' + ('z' * 300) + '&t=638 443 - 10.1.2.3 Mozilla/5.0 - 200 0 0 3'),
    ('2026-12-09 02:00:00 10.0.0.5 GET /' + ('A' * 40) + $q + ',1)' + $sep + 'Shared+Sub+New()+End+Sub/.../.../.../Windows/WinSxS/x86_netfx4-aspnet_webadmin_test/default.aspx - 443 - 203.0.113.50 - - 500 0 0 900'),
    ('2026-12-09 02:00:05 10.0.0.5 GET /' + $outName + ' - 443 - 203.0.113.50 - - 200 0 0 2'),
    ('2026-12-09 03:00:00 10.0.0.5 GET /app/' + ('x' * 255) + '.aspx - 443 - 10.1.2.4 Mozilla/5.0 - 404 0 2 4'),
    '2026-12-09 04:00:00 10.0.0.5 GET /Default.aspx - 443 - 149.104.111.71 curl/8.0 - 200 0 0 10',
    # 查詢字串裡的帳密要遮掉
    '2026-12-09 05:00:00 10.0.0.5 GET /(X(1)S(abc))/Default.aspx token=abc123&x=1 443 - 10.1.2.5 - - 302 0 0 3',
    '2026-12-09 06:00:00 10.0.0.5 GET /app/..+/..+/Default.aspx - 443 - 10.1.2.6 - - 404 0 0 3',
    # 中文搜尋常打出彎引號：只在查詢字串出現，算黃不算紅
    ('2026-12-09 07:00:00 10.0.0.5 GET /search.aspx q=' + $q + '台北' + $q2 + ' 443 - 10.1.2.7 Mozilla/5.0 - 200 0 0 5'),
    # 很短的請求也要抓：讀回 KB*.tmp 輸出檔（User-Agent 以 = 開頭，CSV 要防公式）、路徑裡有 ?
    '2026-12-09 07:10:00 10.0.0.5 GET /kb123456.tmp - 443 - 203.0.113.51 =1+1 - 200 0 0 2',
    '2026-12-09 07:20:00 10.0.0.5 GET /a?b.aspx - 443 - 10.1.2.8 - - 404 0 2 3',
    # 路徑裡只有彎引號（中文網址偶爾會有）：黃
    ('2026-12-09 07:30:00 10.0.0.5 GET /news/' + $q2 + '台北' + $q + '.aspx - 443 - 10.1.2.9 Mozilla/5.0 - 200 0 0 4'),
    # 檢查起點的界線（UTC）：之前一秒的不收、之後一秒的要收
    ($before + ' 10.0.0.5 GET /c?d.aspx - 443 - 10.1.2.10 - - 404 0 2 3'),
    ($after + ' 10.0.0.5 GET /e?f.aspx - 443 - 10.1.2.11 - - 404 0 2 3'),
    # 塞進去的程式：寫檔、解 Base64（網路上建議搜尋的兩個字；字串在執行時才組出來）
    ('2026-12-09 07:40:00 10.0.0.5 GET /x/IO.File.' + 'WriteAll' + 'Bytes(1,Convert.FromBase' + '64String(2))/y.aspx - 443 - 10.1.2.12 - - 404 0 2 3'),
    # 只有 nemesiis 一個字（例如自己網站上的公告頁）：不列
    '2026-12-09 07:50:00 10.0.0.5 GET /news/nemesiis-advisory.aspx - 443 - 10.1.2.13 Mozilla/5.0 - 200 0 0 4',
    # 路徑只有一個彎引號、查詢字串有完整的攻擊形狀（引號、換行字元、VB 片段）：紅
    ('2026-12-09 07:55:00 10.0.0.5 GET /p/' + $q2 + 'a.aspx q=' + $q + ',1)' + $sep + 'Shared+Sub+New() 443 - 10.1.2.14 - - 404 0 2 3')
)
[IO.File]::WriteAllLines((Join-Path $data 'W3SVC99\u_ex261209.log'), $w3c, (New-Object Text.UTF8Encoding($true)))
# 經過代理：X-Forwarded-For 有好幾個 IP，其中一個是已知攻擊 IP
$w3cXff = @(
    '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status X-Forwarded-For',
    '2026-12-09 08:00:00 10.0.0.5 GET /Default.aspx - 443 - 10.0.0.9 Mozilla/5.0 200 0 0 10.20.30.40,+149.104.111.71'
)
[IO.File]::WriteAllLines((Join-Path $data 'W3SVC99\u_ex261209_x.log'), $w3cXff, (New-Object Text.UTF8Encoding($true)))
$he = @(
    '#Software: Microsoft HTTP API 2.0',
    '#Version: 1.0',
    '#Date: 2026-12-09 02:00:00',
    '#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri streamid sc-status s-siteid s-reason s-queuename',
    '2026-12-09 02:00:00 203.0.113.60 51000 10.0.0.5 443 HTTP/1.1 GET /AAAA%E2%80%9D,1)%E2%80%A8Shared%20Sub%20New()/.../Windows/WinSxS/x/default.aspx - 400 - URL -',
    '2026-12-09 02:01:00 10.1.2.3 51001 10.0.0.5 443 HTTP/1.1 GET /normal/path - 400 - BadRequest -',
    # 沒有網址的紀錄：來源 IP 照樣要比對
    '2026-12-09 02:02:00 149.104.111.71 51002 10.0.0.5 443 - - - - - - Timer_ConnectionIdle -',
    # 請求交給網站後被放棄：不能說「沒有執行」
    '2026-12-09 02:03:00 203.0.113.61 51003 10.0.0.5 443 HTTP/1.1 GET /BBBB%E2%80%9D,1)%E2%80%A8Shared%20Sub%20New()/.../Windows/WinSxS/y/default.aspx - - 1 Connection_Abandoned_By_AppPool DefaultAppPool',
    # 沒有記錄原因：無法判斷有沒有送到網站
    '2026-12-09 02:04:00 203.0.113.62 51004 10.0.0.5 443 HTTP/1.1 GET /CCCC%E2%80%9D,1)%E2%80%A8Shared%20Sub%20New()/.../Windows/WinSxS/z/default.aspx - - 1 - -',
    # 短網址、檔名的字母用百分比編碼：解開後才看得出是讀回輸出檔
    '2026-12-09 02:05:00 203.0.113.63 51005 10.0.0.5 443 HTTP/1.1 GET /o_ab12c%64.txt - 400 - BadRequest -',
    # 編碼過的 cookieless session（%28S%28…%29%29）：匯出時要遮掉
    '2026-12-09 02:06:00 203.0.113.64 51006 10.0.0.5 443 HTTP/1.1 GET /%28S%28sessQ7Z9K2W4%29%29/DDDD%E2%80%9D,1)%E2%80%A8Shared%20Sub%20New()/.../Windows/WinSxS/v/default.aspx - 400 - URL -'
)
[IO.File]::WriteAllLines((Join-Path $data 'HTTPERR\httperr1.log'), $he, (New-Object Text.UTF8Encoding($false)))

# ---- 2. 執行 ----
# 輸出用 Out-File -LiteralPath 寫（> 轉向不照字面處理路徑）
function Invoke-Scanner([string]$Log, [string[]]$ScanArgs) {
    & $ps -NoProfile -ExecutionPolicy Bypass -File $target @ScanArgs 2>&1 | Out-File -LiteralPath $Log -Encoding utf8 -Width 4096
    return $LASTEXITCODE
}
$result = Join-Path $out 'result'
$code = Invoke-Scanner (Join-Path $out 'run.log') @('-AllowNonAdmin', '-ExtraW3CLogDir', (Join-Path $data 'W3SVC99'), '-ExtraHttpErrDir', (Join-Path $data 'HTTPERR'), '-OutputDir', $result)
Assert-That ($code -eq 2) "結束碼是 2（有紅）：實際 $code"

# ---- 3. IIS log ----
# 只算假資料那些資料夾的命中：這台電腦如果有真的 IIS log，也會被一起掃
function Test-InData([string]$Path) { return $Path.StartsWith($data + '\', [StringComparison]::OrdinalIgnoreCase) }
$w = @(Import-Csv -LiteralPath (Join-Path $result '03_IIS_log命中.csv') -Encoding UTF8 | Where-Object { Test-InData $_.LogFile })
$red = @($w | Where-Object { $_.Level -eq '紅' })
$yel = @($w | Where-Object { $_.Level -eq '黃' })
Assert-That ($red.Count -eq 7) "IIS log：紅 7 筆（實際 $($red.Count)）"
Assert-That ($yel.Count -eq 7) "IIS log：黃 7 筆（實際 $($yel.Count)）"
Assert-That (@($w | Where-Object { ('{0} {1}' -f $_.date, $_.time) -lt $edge.ToString('yyyy-MM-dd HH:mm:ss') }).Count -eq 0) 'IIS log：檢查起點（換成 UTC）之前的紀錄不列入'
Assert-That (@($w | Where-Object { $_.'c-ip' -eq '10.1.2.11' }).Count -eq 1) 'IIS log：檢查起點之後一秒的紀錄有列入'
Assert-That (@($w | Where-Object { $_.'c-ip' -eq '10.1.2.3' }).Count -eq 0) 'IIS log：一般請求（含很長的查詢字串）不列入'
$atk = @($red | Where-Object { $_.Rules -like '*Unicode 引號*' -and $_.Rules -like '*Unicode 換行字元*' -and $_.Rules -like '*VB 程式碼片段*' -and $_.Rules -like '*WinSxS*' })
Assert-That ($atk.Count -eq 1) 'IIS log：攻擊請求符合引號、換行、VB 片段、WinSxS 四條規則'
Assert-That (@($red | Where-Object { $_.Rules -like '*讀回攻擊輸出檔*' -and $_.'cs-uri-stem' -like '/o_*' }).Count -eq 1) 'IIS log：讀回攻擊輸出檔（o_ 開頭的 .txt）'
Assert-That (@($red | Where-Object { $_.Rules -like '*讀回攻擊輸出檔*' -and $_.'cs-uri-stem' -like '/kb*' }).Count -eq 1) 'IIS log：很短的請求也抓到（讀回 KB*.tmp）'
Assert-That (@($yel | Where-Object { $_.'c-ip' -eq '10.1.2.7' -and $_.Rules -like '*在查詢字串*' }).Count -eq 1) 'IIS log：查詢字串裡的彎引號算黃，不算紅'
Assert-That (@($yel | Where-Object { $_.'c-ip' -eq '10.1.2.9' }).Count -eq 1) 'IIS log：路徑裡只有彎引號算黃，不算紅'
Assert-That (@($yel | Where-Object { $_.'c-ip' -eq '10.1.2.8' }).Count -eq 1) 'IIS log：很短的請求也抓到（路徑有 ?）'
Assert-That (@($red | Where-Object { $_.Rules -like '*來源是已知攻擊 IP*' }).Count -eq 1) 'IIS log：已知攻擊 IP'
Assert-That (@($red | Where-Object { $_.Rules -like '*X-Forwarded-For*' }).Count -eq 1) 'IIS log：X-Forwarded-For 有好幾個 IP 時也比對得到'
Assert-That (@($yel | Where-Object { $_.Rules -like '*超長路徑*' }).Count -eq 1) 'IIS log：超長路徑（黃）'
Assert-That (@($yel | Where-Object { $_.Rules -like '*cookieless*' }).Count -eq 1) 'IIS log：多個 cookieless 標記寫在一起（黃）'
Assert-That (@($yel | Where-Object { $_.Rules -like '*/..+/*' }).Count -eq 1) 'IIS log：空白偽裝的上層路徑（黃）'
Assert-That (@($yel | Where-Object { $_.'c-ip' -eq '10.1.2.5' -and $_.'cs-uri-query' -eq 'token=***&x=1' }).Count -eq 1) 'IIS log：查詢字串裡的 token 遮掉了'
Assert-That (@($yel | Where-Object { $_.'c-ip' -eq '10.1.2.5' -and $_.'cs-uri-stem' -like '*S(***)*' -and $_.'cs-uri-stem' -notlike '*abc*' }).Count -eq 1) 'IIS log：cookieless 網址裡的 session ID 遮掉了'
Assert-That (@($red | Where-Object { $_.'cs(User-Agent)' -eq "'=1+1" }).Count -eq 1) 'IIS log：= 開頭的欄位前面加了 '' （試算表不會當公式）'
Assert-That (@($red | Where-Object { $_.'c-ip' -eq '10.1.2.12' -and $_.Rules -like '*程式碼字樣*' }).Count -eq 1) 'IIS log：網址裡有寫檔、解 Base64 的程式碼字樣（紅）'
Assert-That (@($w | Where-Object { $_.'c-ip' -eq '10.1.2.13' }).Count -eq 0) 'IIS log：只有 nemesiis 一個字（例如公告頁）不列'
Assert-That (@($red | Where-Object { $_.'c-ip' -eq '10.1.2.14' -and $_.Rules -like '*查詢字串有完整的攻擊形狀*' }).Count -eq 1) 'IIS log：路徑有一個彎引號、查詢字串有完整的攻擊形狀（紅）'
$byIp = @(Import-Csv -LiteralPath (Join-Path $result '03_IIS_log命中_依來源IP.csv') -Encoding UTF8 | Where-Object { $_.'c-ip' -eq '203.0.113.50' })
Assert-That ($byIp.Count -eq 1 -and $byIp[0].Red -eq '2') 'IIS log：依來源 IP 的統計（203.0.113.50 紅 2 筆）'

# ---- 4. HTTPERR ----
$h = @(Import-Csv -LiteralPath (Join-Path $result '04_HTTPERR命中.csv') -Encoding UTF8 | Where-Object { Test-InData $_.LogFile })
Assert-That ($h.Count -eq 6 -and @($h | Where-Object { $_.Level -ne '紅' }).Count -eq 0) "HTTPERR：6 筆，都是紅（實際 $($h.Count) 筆）"
Assert-That (@($h | Where-Object { $_.'c-ip' -eq '203.0.113.64' -and $_.'cs-uri'.Contains('%28S%28***%29') -and -not $_.'cs-uri'.Contains('sessQ7Z9K2W4') }).Count -eq 1) 'HTTPERR：編碼過的 cookieless session 遮掉了'
Assert-That (@($h | Where-Object { $_.'c-ip' -eq '203.0.113.62' -and $_.ToApp -like '無法判斷*' }).Count -eq 1) 'HTTPERR：沒有記錄原因的標成「無法判斷」'
Assert-That (@($h | Where-Object { $_.'c-ip' -eq '203.0.113.63' -and $_.Rules -like '*讀回攻擊輸出檔*' }).Count -eq 1) 'HTTPERR：百分比編碼的短網址解開後也抓到'
Assert-That (@($h | Where-Object { $_.'c-ip' -eq '203.0.113.60' -and $_.Rules -like '*編碼的 Unicode 引號*' -and $_.Rules -like '*VB 程式碼片段*' }).Count -eq 1) 'HTTPERR：編碼寫法與解碼後的 VB 片段都抓到'
Assert-That (@($h | Where-Object { $_.'c-ip' -eq '149.104.111.71' }).Count -eq 1) 'HTTPERR：沒有網址的紀錄也比對來源 IP'
Assert-That (@($h | Where-Object { $_.'c-ip' -eq '203.0.113.61' -and $_.ToApp -eq '可能已送到網站' }).Count -eq 1) 'HTTPERR：被網站放棄的請求標成「可能已送到網站」'
Assert-That (@($h | Where-Object { $_.'c-ip' -eq '203.0.113.60' -and $_.ToApp -eq '沒有送到網站' }).Count -eq 1) 'HTTPERR：被 HTTP.sys 擋下的標成「沒有送到網站」'

# ---- 5. 摘要、空白列、資料夾權限 ----
$sum = [IO.File]::ReadAllText((Join-Path $result '00_摘要.txt'), [Text.Encoding]::UTF8)
Assert-That ($sum -like '*讀回攻擊輸出檔成功（200）*') '摘要：列出讀回攻擊輸出檔成功的紅色項目'
Assert-That ($sum -like '*請求可能已送到網站*') '摘要：HTTPERR 有「可能已送到網站」的說明'
Assert-That ($sum -like '*無法判斷有沒有送到網站*') '摘要：HTTPERR 有「無法判斷」的說明'
Assert-That ($sum -notlike '*還沒完成，或中途停止*') '摘要：跑完之後覆寫了「還沒完成」的佔位內容'
$evFile = Join-Path $result '07_事件紀錄.csv'
if (Test-Path -LiteralPath $evFile) {
    Assert-That (@(Import-Csv -LiteralPath $evFile -Encoding UTF8 | Where-Object { -not $_.Time }).Count -eq 0) '事件紀錄：沒有空白列'
}
# 用 .NET 讀權限：從 PowerShell 7 啟動時，Get-Acl 所在的模組可能載入不了
$acl = [System.IO.Directory]::GetAccessControl($result)
Assert-That ([bool]$acl.AreAccessRulesProtected) '結果資料夾：權限不繼承上層'
$want = @('S-1-5-18', 'S-1-5-32-544', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) | Sort-Object -Unique
$got = @($acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value }) | Sort-Object -Unique
Assert-That ((@($want) -join ',') -eq (@($got) -join ',')) ('結果資料夾：權限只有 SYSTEM、Administrators、執行的人（實際 {0}）' -f (@($got) -join ','))

# ---- 6. 結果資料夾不能用的情況 ----
# 已經有檔案：不和上一次的結果混在一起
$code = Invoke-Scanner (Join-Path $out 'run_reuse.log') @('-AllowNonAdmin', '-OutputDir', $result)
Assert-That ($code -eq 3) "結果資料夾已經有檔案：拒絕執行（結束碼 3，實際 $code）"
# 在網站目錄裡（資料夾或上層有 web.config）：結果可能從網址讀到
$site = Join-Path $out 'site'
[void][System.IO.Directory]::CreateDirectory($site)
[IO.File]::WriteAllText((Join-Path $site 'web.config'), '<configuration />')
$code = Invoke-Scanner (Join-Path $out 'run_web.log') @('-AllowNonAdmin', '-OutputDir', (Join-Path $site 'r'))
Assert-That ($code -eq 3 -and -not (Test-Path -LiteralPath (Join-Path $site 'r'))) "結果資料夾在網站目錄裡：拒絕執行、也沒有建資料夾（結束碼 $code）"

# ---- 7. CVE-2026-105519 的判斷函式（不跑掃描）----
& $ps -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'Test-Functions.ps1') 2>&1 | Out-File -LiteralPath (Join-Path $out 'functions.log') -Encoding utf8 -Width 4096
Assert-That ($LASTEXITCODE -eq 0) ('CVE-2026-105519 的判斷函式（Test-Functions.ps1）全部通過（明細在 {0}）' -f (Join-Path $out 'functions.log'))

Write-Host ''
if ($script:fail -eq 0) { Write-Host '全部通過' -ForegroundColor Green; exit 0 }
Write-Host ("{0} 項失敗；明細看 {1}" -f $script:fail, (Join-Path $out 'run.log')) -ForegroundColor Red
exit 1
