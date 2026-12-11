<#
.SYNOPSIS
  NemesIIS（CVE-2026-142748）入侵跡象檢查，另含 CVE-2026-105519（IIS 路徑等價）的修補與跡象（唯讀）。

.DESCRIPTION
  在一台 IIS 主機上，用「以系統管理員身分執行」的 64 位元 Windows PowerShell 5.1 執行。
  只寫入結果資料夾，不修改主機的設定或其他檔案。執行本身仍會在主機上留下痕跡：
  程序建立與 PowerShell 的事件紀錄、讀檔時更新的「最後存取時間」；檢查數位簽章時，
  Windows 可能連網下載憑證資訊並寫進它的快取；IIS 的網站目錄、log 位置設在網路路徑上時，
  會連線到那台主機。服務、全域模組、web.config 的 tempDirectory 在網路路徑上的，不去讀（列黃或寫進缺口）。

  檢查項目：
    1. 修補狀態：System.Web.dll 版本、上次開機、待重開機、更新安裝時間、w3wp 是否在更新後才啟動；
       CVE-2026-105519 看作業系統 build
    2. IIS 站台、應用程式集區、log 位置、全域模組、web.config；
       符合 CVE-2026-105519 前提（Forms 驗證＋web.config 擋沒登入的人）的應用程式
    3. IIS W3C log：攻擊請求的特徵；沒登入卻打開了要登入的頁面（CVE-2026-105519 的可能跡象）
    4. HTTPERR log：被 HTTP.sys 擋下的攻擊請求
    5. Temporary ASP.NET Files：攻擊程式碼編譯後留下的檔案
    6. 已知攻擊留下的檔案（C:\Windows\Temp 等）、網站目錄新增或修改的程式檔
    7. 事件紀錄：ASP.NET、w3wp 當掉與子程序、PowerShell、Defender、新服務、新帳號、排程、清除紀錄
    8. 持續性：排程、服務、Run 機碼、啟動資料夾、WMI 訂閱、本機帳號、Administrators、Defender 排除
    9. 現況：w3wp 的子程序、從可疑位置執行的程式、連線、DNS 快取

  紅＝強烈跡象：立刻通報資安窗口；不要刪檔、不要清 Temporary ASP.NET Files、不要重開機。
  黃＝需人工判讀（可能是佈署或正常維運）。
  沒有紅、黃不代表沒被入侵：見摘要的「資料範圍與缺口」。

  規則與 IOC 來源（2026-12-09～10 的公開資料，仍在更新）：Searchlight Cyber、Huntress、
  Field Effect、Spectrum Security、Beazley Security、Binary Defense、nemesiis.org。
  修好的版本號來自第三方整理（nemesiis.org），以 MSRC 的 CVE-2026-142748 頁面為準。
  CVE-2026-105519：修好的 build 來自 Microsoft 的 KB 頁面（2026-12-11 核對）；前提與找法來自
  Tenable、watchTowr、ThreatDefence（引述 MSRC）。Microsoft 沒有公布攻擊請求的寫法。

.PARAMETER Since
  從哪一天開始查（log、事件紀錄、檔案時間）。預設 2026-12-01。

.PARAMETER OutputDir
  結果資料夾：必須還不存在或是空的（不和上一次的結果混在一起），而且不能在網站目錄裡
  （否則結果和證據複本可能從網址讀到）。預設在本腳本所在資料夾下新建 NemesIIS_<主機名>_<時間>。
  資料夾權限設成只有 SYSTEM、Administrators 和執行的人能存取；設不成功就不執行（結束碼 3）。
  讀不到 IIS 的站台設定時，無法確認預設位置不在網站目錄裡：這時必須用這個參數指定位置。

.PARAMETER ExtraW3CLogDir
  額外要掃的 IIS W3C log 資料夾（例如搬走的舊 log）。

.PARAMETER ExtraHttpErrDir
  額外要掃的 HTTPERR log 資料夾（例如搬走的舊 log）。

.PARAMETER CollectEvidence
  另外把期間內的 IIS log、HTTPERR log、命中的檔案原封不動複製到結果資料夾的 evidence 子資料夾
  （原始內容，網址裡的帳密、token 不會遮掉；超過 100 MB 的非 log 檔不複製）。
  每個檔的來源、複本雜湊與結果列在 10_證據清單.csv。

.PARAMETER AllowNonAdmin
  僅供測試：不是系統管理員也繼續跑（結果會不完整）。

.EXAMPLE
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Find-NemesIISTraces.ps1

.EXAMPLE
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Find-NemesIISTraces.ps1 -Since 2026-11-25 -CollectEvidence

.NOTES
  結束碼：0＝修補已確認、也沒有紅黃；1＝只有黃，或修補有問題、無法確認；2＝入侵跡象有紅；
  3＝沒有執行或沒有完成（不是系統管理員、不是 64 位元、結果資料夾不能用、摘要寫不進去）。
  檔案要存成 UTF-8 with BOM（PS 5.1 讀中文需要）；請存成 .ps1 再執行，不要貼進主控台。
  結果資料夾可能含內部 IP、帳號名稱與指令內容，請當作機敏資料保管
  （匯出時會遮掉看起來像帳密的值，但遮不到的寫法一定有）。
#>
[CmdletBinding()]
param(
    [datetime]$Since = '2026-12-01',
    [string]$OutputDir,
    [string[]]$ExtraW3CLogDir = @(),
    [string[]]$ExtraHttpErrDir = @(),
    [switch]$CollectEvidence,
    [switch]$AllowNonAdmin
)

$ErrorActionPreference = 'Continue'
# 從 PowerShell 7 啟動時會繼承 7 的模組路徑，5.1 會載入到 7 的模組而失敗（例如簽章檢查）：
# 只留 Windows PowerShell 自己的路徑（只影響這次執行）
$env:PSModulePath = (@($env:PSModulePath -split ';' | Where-Object { $_ -and $_ -notmatch '(?i)\\PowerShell\\' })) -join ';'
$ScriptVersion = '1.7（2026-12-11）'
$RunStart = Get-Date
$Computer = $env:COMPUTERNAME
# 攻擊程式 12/8 公開；這之後新出現的東西才用較寬的標準標黃
$ExposureStart = [datetime]'2026-12-08'
# 日期一律用固定格式（地區設定可能用民國曆、或時間分隔符號不是冒號：事件查詢的時間會錯）
$Inv = [Globalization.CultureInfo]::InvariantCulture
# 結果資料夾只給這些帳號：SYSTEM、Administrators、執行的人
$MySid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$OkSids = @('S-1-5-18', 'S-1-5-32-544', $MySid) | Select-Object -Unique

# ---- 已知 IOC（各家 12/9 公布；不完整，有新的就加）----
$IocIps = @('149.104.111.71', '129.226.91.205', '38.102.85.181', '45.39.198.18',
            '38.242.137.130', '134.255.225.217', '180.71.194.241')
$IocIpPrefixes = @('38.33.137.')
$IocPorts = @(4999, 21053, 7000, 8081, 8082, 5999)
$IocDomainRx = [regex]::new('kaquanhao\.oss-cn-hongkong\.aliyuncs\.com|45-39-198-18\.sslip\.io|moneroocean', 'IgnoreCase')
$TunnelDomainRx = [regex]::new('sslip\.io|nip\.io|ngrok|trycloudflare\.com|serveo\.net|loca\.lt', 'IgnoreCase')

# 攻擊字串用的 Unicode 字元：用 [char] 組出來，檔案裡不直接放（換行字元在編輯器、複製貼上時容易被改掉）
$QuoteChars = [string][char]0x201C + [char]0x201D + [char]0xFF02
$SepChars = [string][char]0x2028 + [char]0x2029

# ---- 前置檢查 ----
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $AllowNonAdmin) {
    Write-Host '請用「以系統管理員身分執行」的 PowerShell 跑這支腳本。' -ForegroundColor Red
    exit 3
}
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    Write-Host '請用 64 位元的 PowerShell 執行（32 位元看不到 IIS 設定）。' -ForegroundColor Red
    exit 3
}

$SelfPath = $PSCommandPath

# ---- 共用 ----
$Findings = New-Object System.Collections.Generic.List[object]
$Coverage = New-Object System.Collections.Generic.List[string]
$EvidenceFiles = New-Object System.Collections.Generic.List[string]
$WriteErrors = New-Object System.Collections.Generic.List[string]

function Add-Finding {
    param([string]$Level, [string]$Area, [string]$Text, [string]$Where = '')
    $Findings.Add([pscustomobject]@{ Level = $Level; Area = $Area; Text = $Text; Where = $Where })
}
function Add-Coverage([string]$Text) { $Coverage.Add($Text) }
function Write-Section([string]$Title) { Write-Host ('== ' + $Title) -ForegroundColor Cyan }
# 沒有完整檢查的檔或資料夾：前 20 個寫進「資料範圍與缺口」，摘要列一項黃
function Add-ProblemList($Problems, [string]$Label) {
    if ($Problems.Count -eq 0) { return }
    foreach ($x in ($Problems | Select-Object -First 20)) { Add-Coverage ("{0}：{1}" -f $Label, $x) }
    if ($Problems.Count -gt 20) { Add-Coverage ("{0}：另有 {1} 個問題沒列出" -f $Label, ($Problems.Count - 20)) }
    Add-Finding '黃' '資料不完整' ("{0}：有 {1} 個檔或資料夾沒有完整檢查（讀不到、沒有欄位標頭等，見「資料範圍與缺口」）" -f $Label, $Problems.Count) ''
}

function Limit-Text([string]$Text, [int]$Max) {
    if ($null -eq $Text) { return '' }
    $t = $Text -replace "`r`n|`n|`r", ' | '
    if ($t.Length -gt $Max) { return $t.Substring(0, $Max) + '…' }
    return $t
}

# 匯出前遮掉看起來像帳密的值（判斷用的是原始內容）。遮不到的寫法一定有：結果資料夾仍是機敏資料
# 每條規則的第 1 組是要留下的前綴，第 2 組是要遮掉的值
$SecretRules = @(
    [regex]::new('(?i)((?:password|passwd|pwd|passphrase|secret|client_secret|token|access_token|refresh_token|id_token|apikey|api_key|api-key|accesskey|access_key|secretkey|secret_key|sharedaccesskey)\s*[=:]\s*)("[^"]*"|''[^'']*''|[^\s;&,"'']+)'),
    [regex]::new('(?i)((?<![\w-])(?:--?|/)(?:password|passwd|pwd|pass|secret|token|apikey|api-key|accesskey|rp)(?:\s+|:|=))("[^"]*"|''[^'']*''|\S+)'),
    [regex]::new('((?<![\w-])-P\s+)("[^"]*"|''[^'']*''|\S+)'),
    [regex]::new('(?i)((?:^|[?&;])sig=)([^&\s]+)'),
    [regex]::new('(?i)(\b(?:bearer|basic)\s+)([A-Za-z0-9._~+/=-]{8,})'),
    [regex]::new('(?i)(\b[a-z][a-z0-9+.-]*://[^/\s:@]+:)([^@\s/]+)(?=@)'),
    [regex]::new('(?i)(convertto-securestring\s+(?:-string\s+)?)("[^"]*"|''[^'']*''|\S+)'),
    [regex]::new('(?i)(\bnet1?(?:\.exe)?"?\s+user\s+(?:"[^"]+"|\S+)\s+)(?!/)("[^"]*"|\S+)'),
    # -EncodedCommand 的 Base64（參數可以用 - 或 / 開頭、值可以加引號）：解開後的內容另外遮了，原文也要遮（不然一解碼就看得到）
    [regex]::new('(?i)((?:^|\s)[-/\u2013\u2014\u2015]e(?:c|n\w*)?\s+["'']?)([A-Za-z0-9+/=]{16,})'),
    # cookieless 網址裡的 session、驗證票據：/(S(xxxx))/；HTTPERR 記的是編碼前的原文：/%28S%28xxxx%29%29/
    [regex]::new('((?:^|[(/)]|%2[89])[SAF](?:\(|%28))((?:(?!%29)[^)\s])+)(?=\)|%29)')
)
function Hide-Secret([string]$Text) {
    if (-not $Text) { return $Text }
    $t = $Text
    foreach ($rx in $SecretRules) { $t = $rx.Replace($t, '${1}***') }
    return $t
}
# 試算表會把 = + - @ 開頭的欄位當公式：來自請求的內容（網址、User-Agent）前面加 '
function Protect-Cell([string]$Text) {
    if ($Text.Length -gt 1 -and '=+-@'.IndexOf($Text[0]) -ge 0) { return "'" + $Text }
    if ($Text.Length -gt 0 -and $Text[0] -eq "`t") { return "'" + $Text }
    return $Text
}
function Format-Cell([string]$Text, [int]$Max, [switch]$Secret) {
    $t = $Text
    if ($Secret) { $t = Hide-Secret $t }
    return (Protect-Cell (Limit-Text $t $Max))
}

# 結果檔寫不進去（磁碟滿、權限）：記下來，摘要列成「資料不完整」
function Export-Rows([object[]]$Rows, [string]$Name) {
    $list = @($Rows | Where-Object { $null -ne $_ })
    if ($list.Count -eq 0) { return '' }
    try {
        $list | Export-Csv -LiteralPath (Join-Path $OutputDir $Name) -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
        return $Name
    } catch {
        $WriteErrors.Add(('{0}（{1}）' -f $Name, (Limit-Text $_.Exception.Message 120)))
        return ''
    }
}
function Write-TextFile($Lines, [string]$Name) {
    try {
        $Lines | Out-File -LiteralPath (Join-Path $OutputDir $Name) -Encoding utf8 -ErrorAction Stop
        return $true
    } catch {
        $WriteErrors.Add(('{0}（{1}）' -f $Name, (Limit-Text $_.Exception.Message 120)))
        return $false
    }
}

function Open-SharedStream([string]$Path) {
    New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read,
        ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
}

# XML 一律不處理 DTD、不解析外部資源：web.config 可能被攻擊者改過。外部實體會讓本腳本
# 以系統管理員身分連到別的主機（送出帳號雜湊）；層層展開的實體會吃光記憶體
function Read-XmlSafe([string]$Path, [string]$Text) {
    $settings = New-Object System.Xml.XmlReaderSettings
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $doc = New-Object System.Xml.XmlDocument
    $doc.XmlResolver = $null
    if ($Path) { $src = Open-SharedStream $Path } else { $src = New-Object System.IO.StringReader($Text) }
    try {
        $reader = [System.Xml.XmlReader]::Create($src, $settings)
        try { $doc.Load($reader) } finally { $reader.Dispose() }
    } finally { $src.Dispose() }
    return ,$doc
}

# 網路路徑（\\主機\共用）：去讀會用執行者的身分連到那台主機（可能被收集帳號雜湊）
# \\?\C:\…、\\.\… 是本機的寫法，不算
function Test-RemotePath([string]$Path) {
    return ([string]$Path -match '^\s*"?\\\\' -and [string]$Path -notmatch '^\s*"?\\\\(\?\\[a-z]:\\|\.\\)')
}

function Read-SharedBytes([string]$Path, [long]$MaxBytes = 16MB) {
    $fs = Open-SharedStream $Path
    try {
        $len = [int][Math]::Min($fs.Length, $MaxBytes)
        $buf = New-Object byte[] $len
        $read = 0
        while ($read -lt $len) {
            $n = $fs.Read($buf, $read, $len - $read)
            if ($n -le 0) { break }
            $read += $n
        }
        return ,$buf
    } finally { $fs.Dispose() }
}

function Get-SharedHash([string]$Path) {
    try {
        $fs = Open-SharedStream $Path
        try {
            $sha = [System.Security.Cryptography.SHA256]::Create()
            return ([BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '')
        } finally { $fs.Dispose() }
    } catch { return '（讀不到）' }
}

# 證據複製：先寫成 .partial，寫完算「複本」的雜湊再改成正式檔名；失敗就刪掉不完整的檔
# 回傳複本的 SHA256；失敗回傳空字串
function Copy-Evidence([string]$Source, [string]$Dest) {
    $tmp = $Dest + '.partial'
    try {
        $dir = [System.IO.Path]::GetDirectoryName($Dest)
        if (-not (Test-Path -LiteralPath $dir)) { [void][System.IO.Directory]::CreateDirectory($dir) }
        $in = Open-SharedStream $Source
        try {
            $out = New-Object System.IO.FileStream($tmp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            try { $in.CopyTo($out) } finally { $out.Dispose() }
        } finally { $in.Dispose() }
        $h = Get-SharedHash $tmp
        [System.IO.File]::Move($tmp, $Dest)
        return $h
    } catch {
        try { if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction Stop } } catch { }
        return ''
    }
}

# 網頁原始檔的文字：有 BOM 就照 BOM（UTF-16 的檔用 UTF-8 解會比對不到），沒有就當 UTF-8
function Get-TextFromBytes([byte[]]$Bytes) {
    if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) { return [System.Text.Encoding]::Unicode.GetString($Bytes, 2, $Bytes.Length - 2) }
    if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFE -and $Bytes[1] -eq 0xFF) { return [System.Text.Encoding]::BigEndianUnicode.GetString($Bytes, 2, $Bytes.Length - 2) }
    return [System.Text.Encoding]::UTF8.GetString($Bytes)
}

# 一律回傳陣列（查不到或失敗都是空陣列）；失敗時 $script:EventQueryFailed = $true
function Get-WinEventSafe {
    param([hashtable]$Filter, [string]$LogName, [string]$XPath, [int]$Max = 5000, [string]$Label)
    $script:EventQueryFailed = $false
    try {
        if ($XPath) {
            $r = @(Get-WinEvent -LogName $LogName -FilterXPath $XPath -MaxEvents $Max -ErrorAction Stop)
            if ($Max -gt 1 -and $r.Count -ge $Max) {
                $lbl = $Label; if (-not $lbl) { $lbl = $LogName }
                Add-Coverage ("{0}：筆數達到上限 {1:N0}，只查到 {2} 之後的，更早的沒有查" -f $lbl, $Max, (Format-Time $r[-1].TimeCreated))
                Add-Finding '黃' '資料不完整' ("{0}：筆數太多，只查了最近的 {1:N0} 筆" -f $lbl, $Max) ''
            }
            return ,$r
        }
        $r = @(Get-WinEvent -FilterHashtable $Filter -MaxEvents $Max -ErrorAction Stop)
        if ($Max -gt 1 -and $r.Count -ge $Max) {
            $lbl = $Label; if (-not $lbl) { $lbl = '事件查詢' }
            Add-Coverage ("{0}：筆數達到上限 {1:N0}，只查到 {2} 之後的，更早的沒有查" -f $lbl, $Max, (Format-Time $r[-1].TimeCreated))
            Add-Finding '黃' '資料不完整' ("{0}：筆數太多，只查了最近的 {1:N0} 筆" -f $lbl, $Max) ''
        }
        return ,$r
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return ,@() }
        $script:EventQueryFailed = $true
        if ($_.FullyQualifiedErrorId -like 'NoMatchingLogsFound*' -or $_.FullyQualifiedErrorId -like 'NoMatchingProvidersFound*') {
            if ($Label) { Add-Coverage "$Label：這台沒有這個紀錄" }
            return ,@()
        }
        if ($Label) { Add-Coverage ("$Label：讀取失敗（{0}）" -f (Limit-Text $_.Exception.Message 120)) }
        return ,@()
    }
}

function Get-EventData($Event) {
    $h = @{}
    try {
        $x = [xml]$Event.ToXml()
        foreach ($d in @($x.Event.EventData.Data)) {
            if ($d -and $d.Name) { $h[$d.Name] = [string]$d.'#text' }
        }
    } catch { }
    return $h
}

function Test-IocIp([string]$Ip) {
    if (-not $Ip) { return $false }
    if ($IocIps -contains $Ip) { return $true }
    foreach ($p in $IocIpPrefixes) { if ($Ip.StartsWith($p)) { return $true } }
    return $false
}

# 微軟簽章的檔案（Windows Update 換掉的系統檔會是新建的，但有微軟簽章）
# 'microsoft'＝有效的微軟簽章；'other'＝有效、但不是微軟；'invalid'＝沒有簽章或簽章無效；'unknown'＝這台無法檢查簽章
$SigCheckOk = $true
try { Import-Module Microsoft.PowerShell.Security -ErrorAction Stop } catch {
    try { Import-Module (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1') -ErrorAction Stop } catch { $SigCheckOk = $false }
}
# 'unverifiable'＝驗證不了（信任鏈、讀不到等），和「沒有簽章、內容被改過」（invalid）分開；狀態原文放在 $script:LastSigStatus
$script:LastSigStatus = ''
function Get-SignatureState([string]$Path) {
    $script:LastSigStatus = ''
    if (-not $SigCheckOk) { return 'unknown' }
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $script:LastSigStatus = [string]$sig.Status
        if ($sig.Status -in 'NotSigned', 'HashMismatch') { return 'invalid' }
        if ($sig.Status -ne 'Valid') { return 'unverifiable' }
        if ($sig.SignerCertificate.Subject -match 'O=Microsoft Corporation') { return 'microsoft' }
        return 'other'
    } catch { $script:LastSigStatus = '檢查失敗：' + (Limit-Text $_.Exception.Message 60); return 'unverifiable' }
}
function Test-MicrosoftSigned([string]$Path) { return ((Get-SignatureState $Path) -eq 'microsoft') }

# CSV 一律用 yyyy-MM-dd HH:mm:ss（中文的「上午／下午」不好排序也不好轉換）
function Format-Time($Value) {
    if ($null -eq $Value -or "$Value" -eq '') { return '' }
    try { return ([datetime]$Value).ToString('yyyy-MM-dd HH:mm:ss', $Inv) } catch { return "$Value" }
}

# PowerShell -EncodedCommand 的內容（UTF-16LE Base64；參數可以用 - 或 / 開頭、值可以加引號）；解不開回傳空字串
function Get-DecodedCommand([string]$CommandLine) {
    $m = [regex]::Match([string]$CommandLine, '(?i)(?:^|\s)[-/\u2013\u2014\u2015]e(?:c|n\w*)?\s+["'']?([A-Za-z0-9+/=]{8,})')
    if (-not $m.Success) { return '' }
    $t = ''
    try { $t = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($m.Groups[1].Value)) } catch { return '' }
    # 解出來的要像指令（多半是英數字）：robocopy 的 /e /copyall 這類參數也會被當成 Base64，解出來是亂碼
    if ($t.Length -eq 0 -or ($t -replace '[\x20-\x7E\t\r\n]', '').Length * 2 -gt $t.Length) { return '' }
    return $t
}

# 可疑位置（程式不該從這些地方跑）；ProgramData 只算直接放在根目錄的程式檔（Defender 等合法程式在子資料夾）
$SuspiciousDirRx = [regex]::new('\\(Windows\\Temp|AppData\\Local\\Temp|Users\\Public|PerfLogs|inetpub|Windows\\Tasks|Windows\\Debug|ServiceProfiles\\[^\\]+\\AppData)\\|\\ProgramData\\[^\\]+\.(exe|dll|bat|cmd|ps1|vbs|js|hta)\b', 'IgnoreCase')
# 攻擊專屬的指令內容（紅）
# 攻擊工具的標記是 NEMESIIS-RCE: 這類字串；單一個 nemesiis 會連本腳本的檔名都算進去
$AttackCmdRx = [regex]::new('nemesiis-(rce|cmd)|__nemesiis_done__|nemesiis-end|godpotato|xmrig|moneroocean|stratum\+tcp|--donate-level|invoke-conptyshell|autogenkeys|findstr.*(connectionstring|machinekey)|iex\s*\(\s*(irm|iwr|\(new-object)|irm\s*\(\s*[''"]?http|downloadstring\s*\(\s*[''"]http|downloadfile\s*\(\s*[''"]http|certutil.*-urlcache|o_[a-z0-9]{6}\.txt', 'IgnoreCase')
# 合法腳本也常用、但值得看的指令內容（黃）
$SuspiciousCmdRx = [regex]::new('-enc(odedcommand)?\s|invoke-expression|net\.webclient|invoke-webrequest|frombase64string|certutil.*-decode|bitsadmin|mshta|regsvr32.*/i:', 'IgnoreCase')
$IocFileNameRx = [regex]::new('^(o_[a-z0-9]{6}\.txt|nmx_.*\.txt|kb\d+\.tmp|zz_probe\.txt|gp\.exe|godpotato.*|nm-helper\.exe|iis2\.exe|netsrv\.exe|tesst\.json|b\.bat|xmrig.*)$', 'IgnoreCase')
$SystemBinaryNames = @('svchost.exe', 'lsass.exe', 'csrss.exe', 'services.exe', 'smss.exe', 'winlogon.exe', 'wininit.exe', 'conhost.exe', 'dllhost.exe', 'rundll32.exe', 'taskhostw.exe', 'spoolsv.exe', 'explorer.exe')
# 攻擊者常把這些系統工具複製到暫存資料夾使用：就算有微軟簽章，放在那裡也要看
$LolbinNames = @('powershell.exe', 'pwsh.exe', 'cmd.exe', 'msbuild.exe', 'csc.exe', 'vbc.exe', 'certutil.exe', 'mshta.exe', 'regsvr32.exe',
    'wmic.exe', 'bitsadmin.exe', 'installutil.exe', 'regasm.exe', 'regsvcs.exe', 'cscript.exe', 'wscript.exe', 'whoami.exe', 'net.exe', 'net1.exe')

# w3wp 底下正常會出現的程式：名稱和位置都要對（只看檔名會被同名的程式騙過）
function Get-W3wpChildKind([string]$Image, [string]$CommandLine) {
    $img = [string]$Image
    $n = [IO.Path]::GetFileName($img).ToLowerInvariant()
    $win = [regex]::Escape($env:WINDIR.TrimEnd('\'))
    if ($n -in 'csc.exe', 'vbc.exe', 'cvtres.exe' -and
        ($img -match "(?i)^$win\\Microsoft\.NET\\Framework(64)?\\v[\d.]+\\[^\\]+$" -or
         ((Test-UnderWebRoot $img) -and $img -match '(?i)\\bin\\roslyn\\[^\\]+$'))) { return 'compiler' }
    if ($n -in 'conhost.exe', 'werfault.exe' -and $img -match "(?i)^$win\\(System32|SysWOW64)\\[^\\]+$") { return 'system' }
    # ASP.NET Core Module 啟動 .NET Core 網站時，會用 where.exe 找 dotnet.exe
    if ($n -eq 'where.exe' -and $img -match "(?i)^$win\\(System32|SysWOW64)\\[^\\]+$" -and
        [string]$CommandLine -match '(?i)^\s*"?([a-z]:\\[^"]*\\)?where(\.exe)?"?\s+dotnet(\.exe)?\s*$') { return 'ancm' }
    # ASP.NET Core 網站用 out-of-process 時，w3wp 底下會有 dotnet.exe 或網站自己的 exe：要是 web.config 設定的那個
    if ($n -eq 'dotnet.exe' -and $img -match '(?i)^[a-z]:\\Program Files( \(x86\))?\\dotnet\\dotnet\.exe$') {
        if (Test-AncmLaunch $img $CommandLine) { return 'dotnet' }
        return 'dotnet-other'
    }
    if ($n.EndsWith('.exe') -and (Test-AncmLaunch $img $CommandLine)) { return 'ancm-app' }
    return ''
}

# web.config 的 <aspNetCore processPath=… arguments=…>（第 2 節讀進 $AncmApps）：w3wp 要啟動的就是這個程式
function Get-DllArg([string]$Text) { return ([regex]::Match([string]$Text, '(?i)("[^"]+\.dll"|\S+\.dll)')).Value.Trim('"') }
function Test-AncmLaunch([string]$Image, [string]$CommandLine) {
    $n = [IO.Path]::GetFileName($Image).ToLowerInvariant()
    foreach ($a in $AncmApps) {
        $pp = [Environment]::ExpandEnvironmentVariables([string]$a.ProcessPath)
        $isDotnet = ($pp -match '(?i)(^|\\)dotnet(\.exe)?$')
        if ($n -eq 'dotnet.exe') {
            if (-not $isDotnet) { continue }
            # 主程式要是設定的那個 dotnet.exe（processPath 寫完整路徑時），否則要在 dotnet 的安裝位置：
            # 放在別處的 dotnet.exe，參數對得上也不算（攻擊者可以把自己的程式取名 dotnet.exe）
            if ($pp -match '^(?i)([a-z]:|\\\\)') { if ($Image -ine $pp -and $Image -ine ($pp + '.exe')) { continue } }
            elseif ($Image -notmatch '(?i)^[a-z]:\\Program Files( \(x86\))?\\dotnet\\dotnet\.exe$') { continue }
            $want = Get-DllArg $a.Arguments; $got = Get-DllArg $CommandLine
            if (-not $want -or -not $got) { continue }
            $wantRel = $want -replace '^\.\\', ''
            # 相對路徑（.\MyApp.dll）以網站目錄為準
            if ($got -notmatch '^(?i)([a-z]:|\\\\)') { if (($got -replace '^\.\\', '') -ieq $wantRel) { return $true } }
            elseif ($want -match '^(?i)([a-z]:|\\\\)') { if ($got -ieq $want) { return $true } }
            elseif ($got -ieq (Join-Path $a.Root $wantRel)) { return $true }
        } elseif ($pp -and -not $isDotnet) {
            $full = $pp
            if ($pp -notmatch '^(?i)([a-z]:|\\\\)') { $full = Join-Path $a.Root ($pp -replace '^\.\\', '') }
            if ($Image -ieq $full) { return $true }
        }
    }
    return $false
}
# 報表（RDLC）的 VB 運算式：網站程式在 TEMP 產生 .cmdline 再呼叫 vbc.exe（開發區實際看到的寫法）
#   "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\vbc.exe" /noconfig @"C:\Windows\TEMP\xxxxxxxx.cmdline"
$RdlcCmdRx = [regex]::new('(?i)^\s*"?[^"]*\\vbc\.exe"?\s+/noconfig\s+@"?[a-z]:\\([^"]*\\)?(Windows\\Temp|AppData\\Local\\Temp)\\[^\\"]+\.cmdline"?\s*$')

# 只排除本腳本自己和這一次的結果資料夾（之前的結果資料夾不排除：資料夾名稱可以被冒用）
function Test-OwnOutput([string]$Path) {
    if ($Path -eq $SelfPath) { return $true }
    return $Path.StartsWith($OutputDir.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)
}
function Test-UnderWebRoot([string]$Path) {
    foreach ($wr in $WebRoots) { if ($wr -and $Path.StartsWith($wr.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    return $false
}

function New-FileRow($Level, [string]$Reason, $File, [bool]$WithHash) {
    $h = ''
    if ($WithHash) { $h = Get-SharedHash $File.FullName }
    [pscustomobject]@{
        Level = $Level; Reason = $Reason; Path = $File.FullName; Size = $File.Length
        Created = (Format-Time $File.CreationTime); Modified = (Format-Time $File.LastWriteTime); SHA256 = $h
    }
}


# =====================================================================
# IIS 設定：先讀進來（要先知道網站目錄在哪，才能確認結果資料夾不在網站目錄裡）
# =====================================================================
$ahcPath = "$env:WINDIR\System32\inetsrv\config\applicationHost.config"
$iis = $null
# IIS 共用設定：實際的 applicationHost.config 在 redirection.config 指定的位置（不讀帳號密碼）
$redir = "$env:WINDIR\System32\inetsrv\config\redirection.config"
if (Test-Path -LiteralPath $redir) {
    $rnode = $null; $redirOk = $true
    try { $rx = Read-XmlSafe -Path $redir; $rnode = $rx.SelectSingleNode('//configurationRedirection') } catch { $redirOk = $false }
    if (-not $redirOk) {
        Add-Coverage 'IIS 的 redirection.config 讀不到：不確定是不是用共用設定，站台、log、網站目錄的檢查可能不完整'
        Add-Finding '黃' '資料不完整' 'IIS 的 redirection.config 讀不到：站台、log、網站目錄的檢查可能不完整' ''
    }
    if ($rnode -and $rnode.GetAttribute('enabled') -eq 'true') {
        $shared = ''
        if ($rnode.GetAttribute('path')) { $shared = Join-Path ([Environment]::ExpandEnvironmentVariables($rnode.GetAttribute('path'))) 'applicationHost.config' }
        if ($shared -and (Test-Path -LiteralPath $shared)) {
            $ahcPath = $shared
            Add-Coverage "IIS 使用共用設定：讀取 $shared"
        } else {
            $ahcPath = ''
            Add-Coverage "IIS 使用共用設定，但讀不到實際的設定檔（$shared）：站台、log、模組的檢查都不完整"
            Add-Finding '黃' '資料不完整' 'IIS 使用共用設定但讀不到：站台、log、模組的檢查都不完整' ''
        }
    }
}
# 有沒有 IIS：設定檔在，或有 W3SVC 服務（設定檔讀不到不等於沒有 IIS）
$HasIis = [bool](($ahcPath -and (Test-Path -LiteralPath $ahcPath)) -or (Get-Service -Name W3SVC -ErrorAction SilentlyContinue))
if ($ahcPath -and (Test-Path -LiteralPath $ahcPath)) {
    try { $iis = Read-XmlSafe -Path $ahcPath } catch {
        $iis = $null
        Add-Coverage ('IIS 設定檔讀不到：{0}' -f (Limit-Text $_.Exception.Message 120))
        Add-Finding '黃' '資料不完整' 'IIS 設定檔讀不到：站台、log、模組的檢查都沒做' ''
    }
} elseif (-not $HasIis) {
    Add-Coverage '這台沒有 IIS（找不到 applicationHost.config，也沒有 W3SVC 服務）：IIS 相關檢查略過'
}

# configSource 這類「放在另一個檔」的相對路徑 Rel，放在資料夾 Dir（設定檔所在的資料夾）底下能不能讀：
# 不能指到外面（絕對路徑、..、磁碟代號），路徑上不能有連結（reparse point，可能轉到別處、網路路徑）。
# Dir 本身是網站目錄或 IIS 設定的資料夾：和其他檢查一樣照讀（網站目錄在網路路徑上時會連過去，見檔頭說明）。
# 可以就回傳完整路徑；不行回傳 $null，原因放在 $script:UnsafeWhy。檢查屬性不會去讀連結指到的地方
function Resolve-SafeChild([string]$Dir, [string]$Rel) {
    $script:UnsafeWhy = ''
    $s = ([string]$Rel).Trim()
    $parts = @($s -split '[\\/]' | Where-Object { $_ -and $_ -ne '.' })
    if (-not $s -or [System.IO.Path]::IsPathRooted($s) -or $s.Contains(':') -or $parts -contains '..' -or $parts.Count -eq 0) { $script:UnsafeWhy = '指到所在資料夾以外'; return $null }
    $cur = $Dir
    foreach ($part in $parts) {
        $cur = Join-Path $cur $part
        $attr = $null
        try { $attr = [System.IO.File]::GetAttributes($cur) }
        catch {
            $ie = $_.Exception
            while ($ie.InnerException) { $ie = $ie.InnerException }
            if ($ie -is [System.IO.FileNotFoundException] -or $ie -is [System.IO.DirectoryNotFoundException]) { break }   # 不存在：讀檔時再記
            $script:UnsafeWhy = '讀不到路徑的屬性，無法確認有沒有經過連結'; return $null
        }
        if (($attr -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { $script:UnsafeWhy = ('路徑經過連結（{0}），可能轉到別的位置' -f $cur); return $null }
    }
    return (Join-Path $Dir ($parts -join '\'))
}
# applicationHost.config 的區段實際從哪個檔讀來（configSource 指到別的檔時是那個檔）：明細的依據、修改時間用
$script:AhcSource = @{}
# 設定區段可以用 configSource 放在另一個檔（例如 <sites configSource="sites.config" />）
$script:SectionCache = @{}
function Get-AhcSection([string]$XPath) {
    if (-not $iis) { return $null }
    if ($script:SectionCache.ContainsKey($XPath)) { return $script:SectionCache[$XPath] }
    $n = $iis.SelectSingleNode($XPath)
    if ($n -and $n.GetAttribute('configSource')) {
        $cs = $n.GetAttribute('configSource')
        $src = Resolve-SafeChild (Split-Path $ahcPath -Parent) $cs
        if (-not $src) {
            $n = $null
            Add-Coverage ("IIS 設定 {0} 在另一個檔（{1}），{2}，沒有去讀" -f $XPath, (Limit-Text $cs 120), $script:UnsafeWhy)
            Add-Finding '黃' '資料不完整' ("IIS 設定 {0} 在另一個檔，沒有去讀：相關檢查不完整" -f $XPath) ''
        } else {
            try { $ext = Read-XmlSafe -Path $src; $n = $ext.DocumentElement; $script:AhcSource[$XPath] = $src; Add-Coverage "IIS 設定 $XPath 在另一個檔：讀取 $src" }
            catch {
                $n = $null
                Add-Coverage ("IIS 設定 {0} 在另一個檔（{1}），讀不到：{2}" -f $XPath, $src, (Limit-Text $_.Exception.Message 100))
                Add-Finding '黃' '資料不完整' ("IIS 設定 {0} 在另一個檔，讀不到：相關檢查不完整" -f $XPath) ''
            }
        }
    }
    $script:SectionCache[$XPath] = $n
    return $n
}

# 所有虛擬目錄的實體路徑（網站目錄）
$AllWebPaths = New-Object System.Collections.Generic.List[string]
$sitesSection = Get-AhcSection '/configuration/system.applicationHost/sites'
if ($sitesSection) {
    foreach ($vd in $sitesSection.SelectNodes('site/application/virtualDirectory')) {
        $pp = [Environment]::ExpandEnvironmentVariables($vd.GetAttribute('physicalPath'))
        if ($pp -and -not $AllWebPaths.Contains($pp)) { $AllWebPaths.Add($pp) }
    }
}

# =====================================================================
# 結果資料夾
# =====================================================================
# 在網站目錄裡（IIS 設定的實體路徑，或資料夾本身、上層有 web.config）就回傳那個目錄
function Find-WebContentRoot([string]$Path) {
    $p = $Path.TrimEnd('\')
    foreach ($wr in $AllWebPaths) {
        $w = $wr.TrimEnd('\')
        if ($p -ieq $w -or $p.StartsWith($w + '\', [StringComparison]::OrdinalIgnoreCase)) { return $wr }
    }
    if ($p -match '(?i)\\inetpub\\wwwroot(\\|$)') { return $p }
    # 一路往上找到根目錄
    $d = $p
    while ($d) {
        if (Test-Path -LiteralPath (Join-Path $d 'web.config') -PathType Leaf) { return $d }
        $up = $null
        try { $up = [System.IO.Path]::GetDirectoryName($d) } catch { break }
        if (-not $up -or $up -eq $d) { break }
        $d = $up
    }
    return ''
}
# 讀回來確認結果資料夾的權限：不繼承上層、只有 SYSTEM、Administrators、執行的人，擁有者也是其中之一
# （FAT 磁碟會默默忽略權限；別人搶先建好的資料夾，擁有者是他自己）
function Test-OutputAcl([string]$Dir) {
    try {
        $a = [System.IO.Directory]::GetAccessControl($Dir)
        if (-not $a.AreAccessRulesProtected) { return $false }
        if ($OkSids -notcontains $a.GetOwner([System.Security.Principal.SecurityIdentifier]).Value) { return $false }
        $rules = @($a.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
        if ($rules.Count -eq 0) { return $false }
        foreach ($r in $rules) { if ($OkSids -notcontains $r.IdentityReference.Value) { return $false } }
        return $true
    } catch { return $false }
}
# 建立結果資料夾，權限只給 SYSTEM、Administrators 和執行的人（結果是機敏資料；
# 也避免別人在裡面預先放捷徑，把以系統管理員身分寫入的檔案導到別的地方）
# 上層資料夾不存在時會一起建立（DETAILS.md 有寫）。回傳權限有沒有確實設好（讀回來確認）
function New-OutputDir([string]$Dir) {
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $inh = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    foreach ($sid in $OkSids) {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier($sid)), 'FullControl', $inh, 'None', 'Allow')))
    }
    try {
        if (Test-Path -LiteralPath $Dir) {
            # 既有的空資料夾：擁有者也換成 Administrators（擁有者可以自己把權限改回來）
            $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
            [System.IO.Directory]::SetAccessControl($Dir, $acl)
        }
        else { [void][System.IO.Directory]::CreateDirectory($Dir, $acl) }
    } catch { }
    return (Test-OutputAcl $Dir)
}

$explicitOut = [bool]$OutputDir
if (-not $OutputDir) {
    $base = $PSScriptRoot
    if (-not $base) { $base = (Get-Location).Path }
    $OutputDir = Join-Path $base ('NemesIIS_{0}_{1}' -f $Computer, $RunStart.ToString('yyyyMMdd_HHmmss', $Inv))
}
# 一律用絕對路徑（.NET 的檔案函式看的是程序的目前目錄，和 PowerShell 的目前位置不一定相同）
$OutputDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDir)
# 不能放在網站目錄裡：結果和證據複本（可能有 webshell 的 .aspx）會被網址讀到，甚至被執行
$webHit = Find-WebContentRoot $OutputDir
if ($webHit) {
    Write-Host ('結果資料夾會在網站目錄裡（{0}）：結果和證據可能從網址讀到。' -f $webHit) -ForegroundColor Red
    Write-Host '請把腳本放到網站目錄以外的地方（例如 C:\IR）再執行，或用 -OutputDir 指定網站目錄以外的資料夾。' -ForegroundColor Red
    exit 3
}
# 讀不到 IIS 的站台設定：不知道網站目錄在哪裡，無法確認結果資料夾不會被網址讀到。
# 用預設位置就不執行；用 -OutputDir 明確指定的，照樣執行但一開始就警告
$noSiteInventory = ($HasIis -and -not $sitesSection)
if ($noSiteInventory -and -not $explicitOut) {
    Write-Host '讀不到 IIS 的站台設定（例如共用設定放在網路上、這個帳號讀不到）：無法確認預設的結果資料夾（腳本所在的資料夾）不在網站目錄裡。' -ForegroundColor Red
    Write-Host '請用 -OutputDir 指定一個確定不在任何網站目錄裡的資料夾再執行。' -ForegroundColor Red
    exit 3
}
if ($noSiteInventory) {
    Write-Host ('警告：讀不到 IIS 的站台設定，無法確認 {0} 不在網站目錄裡；這是用 -OutputDir 指定的位置，照樣執行。' -f $OutputDir) -ForegroundColor Red
}
if (Test-Path -LiteralPath $OutputDir -PathType Leaf) { Write-Host ('結果資料夾的位置是一個檔案：' + $OutputDir) -ForegroundColor Red; exit 3 }
if (-not $explicitOut) {
    # 預設名稱一律新建：已經存在（同一秒啟動的另一次執行，或別人搶先建好）就加序號
    $baseOut = $OutputDir; $n = 2
    while (Test-Path -LiteralPath $OutputDir) { $OutputDir = '{0}_{1}' -f $baseOut, $n; $n++ }
} elseif (Test-Path -LiteralPath $OutputDir) {
    $existing = $null
    try { $existing = @(Get-ChildItem -LiteralPath $OutputDir -Force -ErrorAction Stop) } catch {
        Write-Host ('結果資料夾的內容讀不到（{0}）：{1}' -f $OutputDir, $_.Exception.Message) -ForegroundColor Red
        exit 3
    }
    if ($existing.Count -gt 0) {
        Write-Host ('結果資料夾裡已經有檔案（{0}）：為了不和上一次的結果混在一起，請指定新的資料夾。' -f $OutputDir) -ForegroundColor Red
        exit 3
    }
    # 既有的空資料夾要是系統管理員或你自己建的：別人建的，可能在裡面動過手腳
    $own = ''
    try { $own = [System.IO.Directory]::GetAccessControl($OutputDir).GetOwner([System.Security.Principal.SecurityIdentifier]).Value } catch { }
    if ($OkSids -notcontains $own) {
        $ownName = $own
        try { $ownName = (New-Object System.Security.Principal.SecurityIdentifier($own)).Translate([System.Security.Principal.NTAccount]).Value } catch { }
        Write-Host ('結果資料夾的擁有者是 {0}，不是系統管理員或你自己（{1}）：可能是別人預先建好的。請指定新的資料夾。' -f $ownName, $OutputDir) -ForegroundColor Red
        exit 3
    }
}
# 權限設不成功（例如網路磁碟、FAT 隨身碟）就不執行：結果是機敏資料
if (-not (New-OutputDir $OutputDir)) {
    if (-not (Test-Path -LiteralPath $OutputDir -PathType Container)) { Write-Host ('結果資料夾建不起來：' + $OutputDir) -ForegroundColor Red; exit 3 }
    Write-Host ('結果資料夾的權限設不成功（{0}）：結果是機敏資料，權限沒設好就不執行。' -f $OutputDir) -ForegroundColor Red
    Write-Host '請改用本機 NTFS 磁碟上的資料夾（例如 C:\IR）：網路磁碟、隨身碟常設不了權限。' -ForegroundColor Red
    exit 3
}
# 先獨占建立摘要檔，佔住這個資料夾：同時啟動的另一次執行會建立失敗而停下。
# 摘要最後會覆寫；中途停止時，留下的就是「沒有完成」
try {
    $claim = New-Object System.IO.FileStream((Join-Path $OutputDir '00_摘要.txt'), [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        $claimText = [System.Text.Encoding]::UTF8.GetBytes(("（這次檢查還沒完成，或中途停止了；開始時間 {0}）`r`n" -f $RunStart.ToString('yyyy-MM-dd HH:mm:ss', $Inv)))
        $claim.Write($claimText, 0, $claimText.Length)
    } finally { $claim.Dispose() }
} catch {
    Write-Host ('結果資料夾已經有另一次執行在用（{0}）：請稍後再執行，或指定新的資料夾。' -f $OutputDir) -ForegroundColor Red
    exit 3
}
# 權限設好、佔住之後再看一次：裡面只能有剛建立的摘要檔
# （設權限之前被塞進來的檔案或捷徑，之後會被覆寫，或把以系統管理員身分寫入的檔案導到別處）
$inside = @(Get-ChildItem -LiteralPath $OutputDir -Force -ErrorAction SilentlyContinue)
if ($inside.Count -ne 1 -or $inside[0].Name -ne '00_摘要.txt') {
    Write-Host ('結果資料夾在設定權限之前被放進了其他東西（{0}）：可能有人搶先寫入。請指定新的資料夾。' -f $OutputDir) -ForegroundColor Red
    exit 3
}
if ($noSiteInventory) {
    Add-Finding '黃' '結果資料夾' ('讀不到 IIS 的站台設定：無法確認結果資料夾不在網站目錄裡（只檢查了上層的 web.config 與 inetpub\wwwroot）；請確認 {0} 不會被網址讀到' -f $OutputDir) ''
}
if (-not $SigCheckOk) {
    Add-Coverage '數位簽章檢查無法執行（Microsoft.PowerShell.Security 模組載入失敗）：IIS 全域模組沒有判斷是否被換掉，期間內新建的程式檔一律列黃'
    Add-Finding '黃' '資料不完整' '數位簽章檢查無法執行：IIS 全域模組沒有判斷是否被換掉（見「資料範圍與缺口」）' ''
}


# =====================================================================
Write-Section '1. 修補狀態'
# =====================================================================
$patch = New-Object System.Collections.Generic.List[string]
# 修補「無法確認」的原因：摘要會逐條列出（沒有驗證到，就不說「沒問題」）
$PatchUnknown = New-Object System.Collections.Generic.List[string]
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
$osBuild = 0
if ($cv) { $osBuild = [int]$cv.CurrentBuild }
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$lastBoot = $null
if ($os) { $lastBoot = $os.LastBootUpTime }
$patch.Add(('作業系統：{0}（build {1}.{2}）' -f $os.Caption, $cv.CurrentBuild, $cv.UBR))
$patch.Add(('上次開機：{0}' -f (Format-Time $lastBoot)))
$ndp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
if ($ndp) { $patch.Add(('.NET Framework 4.x：{0}（Release {1}）' -f $ndp.Version, $ndp.Release)) }

if ($osBuild -in 9200, 9600) {
    Add-Finding '修補' '修補' 'Windows Server 2012／2012 R2 沒有這個洞的修補：只能隔離網路或停掉 ASP.NET 網站，並規劃搬遷' '01_修補狀態.txt'
}
$knownOs = $osBuild -in 14393, 17763, 20348
if (-not $knownOs -and $osBuild -notin 9200, 9600) {
    $PatchUnknown.Add(("這版 Windows（build {0}）不在修好版本的對照表裡：請對照 MSRC" -f $osBuild))
}

function Get-FixedVersion([string]$FileVersion) {
    if ($FileVersion -notmatch '^(\d+)\.(\d+)\.(\d+)\.(\d+)') { return $null }
    $v = [version]$Matches[0]
    $fixed = $null; $line = '未知'
    if ($v.Major -eq 4 -and $v.Minor -eq 8 -and $v.Build -ge 9000) { $fixed = [version]'4.8.9366.0'; $line = '4.8.1' }
    elseif ($v.Major -eq 4 -and $v.Minor -eq 8) { $fixed = [version]'4.8.4813.0'; $line = '4.8' }
    elseif ($v.Major -eq 4 -and $v.Minor -in 6, 7) { $fixed = [version]'4.7.4152.0'; $line = '4.6.2～4.7.2' }
    elseif ($v.Major -eq 2) {
        $line = '3.5'
        switch ($osBuild) { 14393 { $fixed = [version]'2.0.50727.8990' } 17763 { $fixed = [version]'2.0.50727.9077' } 20348 { $fixed = [version]'2.0.50727.9192' } }
    }
    return [pscustomobject]@{ Current = $v; Fixed = $fixed; Line = $line }
}

$swFiles = @(
    "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll",
    "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\System.Web.dll",
    "$env:WINDIR\Microsoft.NET\assembly\GAC_64\System.Web\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.Web.dll",
    "$env:WINDIR\Microsoft.NET\assembly\GAC_32\System.Web\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.Web.dll",
    "$env:WINDIR\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll",
    "$env:WINDIR\Microsoft.NET\Framework\v2.0.50727\System.Web.dll"
)
$patchFileOk = $true
$swChecked = 0
$patch.Add('')
$patch.Add('System.Web.dll（要不低於修好的版本）：')
foreach ($f in $swFiles) {
    # 不存在的跳過；存在但讀不到的不能當成「沒有」（列「無法確認」）
    $fv = ''; $readErr = ''
    try { $fv = (Get-Item -LiteralPath $f -Force -ErrorAction Stop).VersionInfo.FileVersion }
    catch [System.Management.Automation.ItemNotFoundException] { continue }
    catch { $readErr = Limit-Text $_.Exception.Message 80 }
    if ($readErr) { $patch.Add("  $f → 讀不到（$readErr）"); $PatchUnknown.Add("$f 讀不到（$readErr）"); continue }
    $r = Get-FixedVersion $fv
    if (-not $r) { $patch.Add("  $f → $fv（無法判讀）"); $PatchUnknown.Add("$f 的版本讀不到"); continue }
    $cur = $r.Current; $fixed = $r.Fixed; $line = $r.Line
    if ($fixed) {
        $swChecked++
        $ok = $cur -ge $fixed
        if (-not $ok) { $patchFileOk = $false }
        $mark = '未修補'
        if ($ok) { $mark = '已修補' }
        $note = ''
        if (-not $knownOs) { $note = '（這版 Windows 的修好版本未經確認，請對照 MSRC）' }
        $patch.Add(("  {0} → {1}（{2} 線，修好版本 {3}：{4}）{5}" -f $f, $cur, $line, $fixed, $mark, $note))
    } else {
        $patch.Add(("  {0} → {1}（{2}：沒有對照表，請對照 MSRC）" -f $f, $cur, $line))
        $PatchUnknown.Add(("{0} 是 {1} 版，沒有修好版本的對照表" -f $f, $cur))
    }
}
if ($swChecked -eq 0 -and $PatchUnknown.Count -eq 0) { $PatchUnknown.Add('找不到 System.Web.dll，沒有比對版本') }
if (-not $patchFileOk) {
    Add-Finding '修補' '修補' 'System.Web.dll 低於修好的版本：還沒修補 NemesIIS。先隔離或停站；重開機前先加 -CollectEvidence 跑一次保全證據，再裝 12 月的 .NET Framework 更新並重開機' '01_修補狀態.txt'
}

# 待重開機
# 機碼在＝等待重開機；讀不到（權限或其他錯誤）不能當成「沒有」
function Test-RegKey([string]$Path) {
    try { [void](Get-Item -LiteralPath $Path -ErrorAction Stop); return 'yes' }
    catch [System.Management.Automation.ItemNotFoundException] { return 'no' }
    catch { return 'error' }
}
$pending = @(); $pendingUnknown = $false
foreach ($rk in @(
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'; Name = 'CBS RebootPending' },
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'; Name = 'WindowsUpdate RebootRequired' })) {
    $st = Test-RegKey $rk.Path
    if ($st -eq 'yes') { $pending += $rk.Name }
    elseif ($st -eq 'error') { $pendingUnknown = $true; $PatchUnknown.Add(('讀不到 {0} 機碼：無法確認有沒有等待重開機' -f $rk.Name)) }
}
$patch.Add('')
if ($pending.Count -gt 0) {
    $patch.Add('待重開機：是（' + ($pending -join '、') + '）')
    # 檔案已是修好的版本時，等重開機的可能是別的更新：說「無法確認」，不說「還會被打」
    if ($patchFileOk -and $swChecked -gt 0) {
        $PatchUnknown.Add('有更新在等重開機：System.Web.dll 已是修好的版本，但重開機前不能確定修補都已生效（等的也可能是別的更新）；建議重開機')
    } else {
        Add-Finding '修補' '修補' '有更新在等重開機：重開機前，裝好的修補可能還沒生效' '01_修補狀態.txt'
    }
} elseif ($pendingUnknown) { $patch.Add('待重開機：無法確認（讀不到機碼）') } else { $patch.Add('待重開機：否') }

# CVE-2026-105519（IIS 的路徑等價問題）：修補是 12/10 的 Windows 緊急更新（累積更新，也包含 12/8 的作業系統修補）。
# 看作業系統的 build：UBR 要不低於修好的版本。修好的 build、KB 來自 Microsoft 的 KB 頁面（2026-12-11 核對）
$Fix105519 = @{
    14393 = @{ Ubr = 9784; Kb = 'KB5143581' }    # Windows Server 2016（Windows 10 1607 LTSB 同一版號）
    17763 = @{ Ubr = 9625; Kb = 'KB5143582' }    # Windows Server 2019（Windows 10 1809 LTSC 同一版號）
    20348 = @{ Ubr = 6019; Kb = 'KB5143584' }    # Windows Server 2022
    26100 = @{ Ubr = 34034; Kb = 'KB5143580' }   # Windows Server 2025（Windows 11 24H2 也是 26100，但版號是另一套，不在表裡）
}
# Windows Server 2025 Datacenter: Azure Edition 的 hotpatch（build 26100.33922，不用重開機）
$Hotpatch105519 = 'KB5143588'
# Ubr：讀不到時傳 -1。HasHotpatch：$true、$false；查不到已安裝的更新清單時是 $null（不能當成「沒有」）
function Get-Patch105519([int]$Build, [int]$Ubr, [string]$InstallType, $HasHotpatch) {
    if ($Build -in 9200, 9600) { return [pscustomobject]@{ State = 'nofix'; Fixed = ''; Kb = ''; Why = '' } }
    $t = $Fix105519[$Build]
    if (-not $t -or ($Build -eq 26100 -and $InstallType -notlike 'Server*')) { return [pscustomobject]@{ State = 'unknown'; Fixed = ''; Kb = ''; Why = '不在修好版本的對照表裡' } }
    $fixed = '{0}.{1}' -f $Build, $t.Ubr
    if ($Ubr -lt 0) { return [pscustomobject]@{ State = 'unknown'; Fixed = $fixed; Kb = $t.Kb; Why = '讀不到作業系統 build 的最後一段（UBR）' } }
    if ($Ubr -ge $t.Ubr) { return [pscustomobject]@{ State = 'ok'; Fixed = $fixed; Kb = $t.Kb; Why = '' } }
    if ($Build -eq 26100) {
        if ($HasHotpatch -eq $true) { return [pscustomobject]@{ State = 'hotpatch'; Fixed = $fixed; Kb = $Hotpatch105519; Why = '' } }
        if ($null -eq $HasHotpatch) { return [pscustomobject]@{ State = 'unknown'; Fixed = $fixed; Kb = $t.Kb; Why = ('低於 {0}，又查不到已安裝的更新清單，無法確認有沒有 hotpatch {1}' -f $fixed, $Hotpatch105519) } }
    }
    return [pscustomobject]@{ State = 'old'; Fixed = $fixed; Kb = $t.Kb; Why = '' }
}
$osUbr = -1
if ($cv -and $null -ne $cv.UBR) { $osUbr = [int]$cv.UBR }
$hasHp = $false
if ($osBuild -eq 26100 -and $osUbr -ge 0 -and $osUbr -lt $Fix105519[26100].Ubr) {
    try { $hasHp = [bool](@(Get-HotFix -ErrorAction Stop) | Where-Object { $_.HotFixID -eq $Hotpatch105519 }) } catch { $hasHp = $null }
}
$instType = ''
if ($cv) { $instType = [string]$cv.InstallationType }
$P105 = Get-Patch105519 $osBuild $osUbr $instType $hasHp
$ubrText = [string]$osUbr
if ($osUbr -lt 0) { $ubrText = '?' }
$patch.Add('')
$patch.Add('CVE-2026-105519（IIS，12/10 的 Windows 緊急更新；看作業系統 build）：')
switch ($P105.State) {
    'ok' {
        if ($pending.Count -gt 0) {
            $patch.Add(('  build {0}.{1}，已是修好的版本 {2}（{3}），但有更新在等重開機：重開機前不能確定修補已生效' -f $osBuild, $ubrText, $P105.Fixed, $P105.Kb))
            $PatchUnknown.Add('CVE-2026-105519：作業系統 build 已是修好的版本，但有更新在等重開機，重開機前不能確定修補都已生效；建議重開機')
        } elseif ($pendingUnknown) {
            # 讀不到待重開機的機碼：摘要已列「無法確認」，這裡也不說「已修補」
            $patch.Add(('  build {0}.{1}，已是修好的版本 {2}（{3}），但讀不到待重開機的機碼：不能確定修補已生效' -f $osBuild, $ubrText, $P105.Fixed, $P105.Kb))
        } else {
            $patch.Add(('  build {0}.{1}，不低於修好的版本 {2}（{3}）：已修補' -f $osBuild, $ubrText, $P105.Fixed, $P105.Kb))
        }
    }
    'hotpatch' { $patch.Add(('  build {0}.{1}，已裝 hotpatch {2}（不用重開機）：已修補' -f $osBuild, $ubrText, $P105.Kb)) }
    'old' {
        $why = '還沒修補'
        if ($pending.Count -gt 0) { $why = '還沒修補，或已經裝了、還沒重開機（目前有更新在等重開機）' }
        $patch.Add(('  build {0}.{1}，低於修好的版本 {2}（{3}）：{4}' -f $osBuild, $ubrText, $P105.Fixed, $P105.Kb, $why))
        Add-Finding '修補' '修補' ('CVE-2026-105519：作業系統 build {0}.{1} 低於修好的版本 {2}，{3}。裝 12/10 的 Windows 緊急更新（{4}）並重開機；重開機前先加 -CollectEvidence 跑一次保全證據' -f $osBuild, $ubrText, $P105.Fixed, $why, $P105.Kb) '01_修補狀態.txt'
    }
    'nofix' {
        $patch.Add('  Windows Server 2012／2012 R2：Microsoft 的修補清單裡沒有')
        $PatchUnknown.Add('CVE-2026-105519：Microsoft 的修補清單沒有 Windows Server 2012／2012 R2，無法確認有沒有影響：當作會被打（隔離或停掉 ASP.NET 網站，規劃搬遷）')
    }
    default {
        $patch.Add(('  build {0}.{1}：{2}，請對照 MSRC' -f $osBuild, $ubrText, $P105.Why))
        $PatchUnknown.Add(('CVE-2026-105519：這版 Windows（build {0}.{1}）{2}：請對照 MSRC' -f $osBuild, $ubrText, $P105.Why))
    }
}

# 更新安裝紀錄
# 這次修補的 KB（第三方整理，見 DETAILS.md）：用來找安裝時間、判斷安裝失敗和這次修補有沒有關係
# KB5139772 是 Windows Update 上顯示的 Server 2019 .NET 合併更新（開發區實際看到，裡面的 4.8 元件是 KB5137289）
$FixKbs = @('KB5137289', 'KB5137290', 'KB5137287', 'KB5137284', 'KB5137295', 'KB5134786', 'KB5139772')
# 這次修補（上面的 KB）的安裝完成時間：比對 w3wp 的啟動時間只用它
$netInstallTime = $null
# 其他 .NET 更新（不在清單裡：可能是之後的累積更新，也可能和這次修補無關）：只列出，不拿來比對
$otherNetTime = $null
$kbPending = @{}; $kbInstalled = @{}
# 更新紀錄至少從 12/8（修補釋出）查起，不受 -Since 影響
$wuStart = $Since
if ($wuStart -gt [datetime]'2026-12-08') { $wuStart = [datetime]'2026-12-08' }
$wu = Get-WinEventSafe -Filter @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; Id = 19, 20; StartTime = $wuStart } -Label 'Windows Update 安裝紀錄'
$patch.Add('')
$patch.Add('Windows Update 安裝紀錄（19＝成功、20＝失敗）：')
$wuOk = @{}
$wuFail = New-Object System.Collections.Generic.List[object]
foreach ($e in @($wu | Sort-Object TimeCreated)) {
    $msg = [string]$e.Message
    $patch.Add(('  {0}  [{1}]  {2}' -f (Format-Time $e.TimeCreated), $e.Id, (Limit-Text $msg 220)))
    $kb = ([regex]::Match($msg, 'KB\d{6,8}')).Value
    $isFix = [bool]($kb -and $FixKbs -contains $kb)
    # 這次的修補 12/8 才釋出：之前的 .NET 更新不算
    $after = ($e.TimeCreated -ge [datetime]'2026-12-08')
    $related = $after -and ($isFix -or ($msg -match '\.NET Framework'))
    if ($e.Id -eq 19) {
        if ($kb) { $wuOk[$kb] = $e.TimeCreated }
        if ($after -and $isFix) { $netInstallTime = $e.TimeCreated }
        elseif ($related) { $otherNetTime = $e.TimeCreated }
    } elseif ($e.Id -eq 20) {
        $wuFail.Add([pscustomobject]@{ Time = $e.TimeCreated; Kb = $kb; Related = $related; Text = $msg })
    }
}
# Setup 紀錄只看服務堆疊（Microsoft-Windows-Servicing）。同一個事件編號也會記「暫存」「移除」：
# 只算目標狀態是 Installed 的（看事件欄位；訊息文字各語系不同）
$setup = Get-WinEventSafe -Filter @{ LogName = 'Setup'; ProviderName = 'Microsoft-Windows-Servicing'; StartTime = $wuStart } -Label 'Setup 紀錄'
$patch.Add('')
$patch.Add('Setup 紀錄（2＝狀態變更完成、4＝需要重開機；[ ] 裡是目標狀態，Installed 才算安裝）：')
foreach ($e in @($setup | Sort-Object TimeCreated)) {
    $msg = [string]$e.Message
    $kb = ''; $state = ''
    if ($e.Id -in 2, 4) { try { $kb = [string]$e.Properties[0].Value; $state = [string]$e.Properties[2].Value } catch { } }
    if ($kb -notmatch '^KB\d{6,8}$') { $kb = ([regex]::Match($msg, 'KB\d{6,8}')).Value }
    $stateNote = ''
    if ($state) { $stateNote = ' [' + $state + ']' }
    $patch.Add(('  {0}  [{1}]{2}  {3}' -f (Format-Time $e.TimeCreated), $e.Id, $stateNote, (Limit-Text $msg 200)))
    # 用 wusa 手動裝的更新，Windows Update 紀錄裡沒有：從 Setup 紀錄補安裝時間
    if ($kb -and $FixKbs -contains $kb -and $state -eq 'Installed') {
        if ($e.Id -eq 4 -and -not $kbPending.ContainsKey($kb)) { $kbPending[$kb] = $e.TimeCreated }
        if ($e.Id -eq 2) {
            if (-not $kbInstalled.ContainsKey($kb)) { $kbInstalled[$kb] = New-Object System.Collections.Generic.List[datetime] }
            $kbInstalled[$kb].Add($e.TimeCreated); $wuOk[$kb] = $e.TimeCreated
            if (-not $netInstallTime -or $e.TimeCreated -gt $netInstallTime) { $netInstallTime = $e.TimeCreated }
        }
    }
}
if ($otherNetTime -and -not $netInstallTime) {
    $patch.Add(('（{0} 有其他 .NET 更新，不在這次修補的 KB 清單裡：不能確定它包含這次的修補，沒有拿來比對 w3wp 的啟動時間）' -f (Format-Time $otherNetTime)))
}
# 需要重開機的更新，是在開機過程中才完成（Setup 4「必須先重新開機」在開機前、2「已安裝」在開機後；
# Windows Update 的成功紀錄也是開機後才寫）。這種情況，開機時檔案就已換好，開機之後啟動的 w3wp 都是新版
# 要有證據：同一個 KB 開機前要求重開機，開機後 15 分鐘內完成（開發區實際是開機後 11 秒）；
# 開機後很久才完成的（例如開機時失敗、之後重試）不算。之後也沒有更晚的修補安裝紀錄（5 分鐘內的算同一次）
$CompletedAtBoot = $false
if ($lastBoot -and $netInstallTime -and $netInstallTime -ge $lastBoot) {
    $bootDone = $null
    foreach ($kb in $kbPending.Keys) {
        if ($kbPending[$kb] -ge $lastBoot -or -not $kbInstalled.ContainsKey($kb)) { continue }
        foreach ($t in $kbInstalled[$kb]) {
            if ($t -ge $lastBoot -and $t -le $lastBoot.AddMinutes(15) -and (-not $bootDone -or $t -gt $bootDone)) { $bootDone = $t }
        }
    }
    if ($bootDone -and $netInstallTime -le $bootDone.AddMinutes(5)) { $CompletedAtBoot = $true }
}
# 比對 w3wp 啟動時間用的時間點：開機時才完成的，用開機時間
$netCutoff = $netInstallTime
if ($CompletedAtBoot) { $netCutoff = $lastBoot }
# 安裝失敗：之後同一個 KB 又裝成功的不算；和 .NET Framework、這次修補無關的只列在 01_修補狀態.txt
$otherFail = 0
foreach ($x in $wuFail) {
    if ($x.Kb -and $wuOk.ContainsKey($x.Kb) -and $wuOk[$x.Kb] -gt $x.Time) { continue }
    if (-not $x.Related) { $otherFail++; continue }
    if ($patchFileOk -and $swChecked -gt 0) {
        $patch.Add(('（{0} 的 .NET 更新安裝失敗，但 System.Web.dll 已是修好的版本）' -f (Format-Time $x.Time)))
    } else {
        Add-Finding '修補' '修補' ('.NET Framework 更新安裝失敗：{0}' -f (Limit-Text $x.Text 150)) '01_修補狀態.txt'
    }
}
if ($otherFail -gt 0) { Add-Coverage ("Windows Update：有 {0} 個和這次修補無關的更新安裝失敗（列在 01_修補狀態.txt）" -f $otherFail) }
$patch.Add('')
$patch.Add('Get-HotFix（檢查起點之後）：')
foreach ($h in @(Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $_.InstalledOn -and $_.InstalledOn -ge $Since.Date } | Sort-Object InstalledOn)) {
    $patch.Add(('  {0}  {1}  {2}' -f $h.HotFixID, $h.Description, $h.InstalledOn.ToString('yyyy-MM-dd', $Inv)))
}

# w3wp 實際載入的 System.Web
$patch.Add('')
$patch.Add('執行中的 w3wp（啟動時間要晚於 .NET 更新的安裝時間；模組版本讀的是磁碟上的檔案，只供參考）：')
$w3 = @(); $w3Ok = $true
try { $w3 = @(Get-CimInstance Win32_Process -Filter "Name='w3wp.exe'" -ErrorAction Stop) } catch {
    # 讀不到不等於沒有：沒辦法比對啟動時間
    $w3Ok = $false
    $PatchUnknown.Add(('讀不到執行中的 w3wp（{0}）：無法比對它們是不是更新後才啟動' -f (Limit-Text $_.Exception.Message 80)))
    $patch.Add('  （讀不到執行中的 w3wp）')
}
if ($w3Ok -and $w3.Count -eq 0) { $patch.Add('  （目前沒有 w3wp：集區還沒收到請求）') }
if ($w3.Count -gt 0 -and -not $netInstallTime) {
    $PatchUnknown.Add('找不到這次修補（KB 清單）的安裝紀錄，無法比對執行中的 w3wp 是不是修補後才啟動（請確認上次開機在裝更新之後）')
    $patch.Add('  （找不到這次修補的安裝紀錄，無法比對 w3wp 是不是修補後才啟動：請確認上次開機在裝更新之後）')
}
foreach ($wp in $w3) {
    $pool = ''
    if ($wp.CommandLine -match '-ap\s+"([^"]+)"') { $pool = $Matches[1] }
    $started = $wp.CreationDate
    $stale = [bool]($netCutoff -and $started -lt $netCutoff)
    $staleUnsure = $false
    if ($stale -and -not $CompletedAtBoot -and $lastBoot -and ($netCutoff - $lastBoot).TotalMinutes -le 10) {
        # 開機後幾分鐘內才有的安裝紀錄：可能是開機時完成的安裝（那就是新版），也可能不是；沒有證據就列「無法確認」
        $staleUnsure = $true
        $PatchUnknown.Add(("w3wp（集區 {0}）在開機後、.NET 更新的安裝紀錄（{1}）之前啟動：可能是開機時才完成的安裝，也可能還在用舊版；回收該集區最保險" -f $pool, (Format-Time $netCutoff)))
    } elseif ($stale) {
        Add-Finding '修補' '修補' ("w3wp（集區 $pool）在 .NET 更新裝好（{0}）之前就啟動，可能還在用舊版：請回收該集區或重開機" -f (Format-Time $netCutoff)) '01_修補狀態.txt'
    }
    $loaded = @(); $why = ''
    try {
        $proc = Get-Process -Id $wp.ProcessId -ErrorAction Stop
        foreach ($m in $proc.Modules) {
            if ($m.ModuleName -in 'System.Web.dll', 'System.Web.ni.dll') { $loaded += $m }
        }
    } catch { $why = Limit-Text $_.Exception.Message 80 }
    $mods = '模組清單裡沒有 System.Web（可能是 32 位元集區或還沒載入）'
    if ($why) { $mods = '讀不到模組（' + $why + '）' }
    if ($loaded.Count -gt 0) {
        $mods = @(foreach ($m in $loaded) {
            $fv = $m.FileVersionInfo.FileVersion
            $r = Get-FixedVersion $fv
            $mark = ''
            if ($r -and $r.Fixed -and $r.Current -lt $r.Fixed) {
                $mark = '舊版！'
                Add-Finding '修補' '修補' ("w3wp（集區 $pool）的 System.Web 模組檔案是舊版 $($r.Current)：請回收該集區或重開機") '01_修補狀態.txt'
            }
            '{0} {1} {2}' -f $m.ModuleName, $fv, $mark
        }) -join '; '
    }
    $flag = ''
    if ($staleUnsure) { $flag = '  ← 開機後、安裝紀錄之前啟動（無法確認）' }
    elseif ($stale) { $flag = '  ← 更新前就啟動' }
    $patch.Add(('  PID {0}  集區 {1}  啟動 {2}：{3}{4}' -f $wp.ProcessId, $pool, (Format-Time $started), $mods, $flag))
}
# 裝好更新之後有沒有重開機（沒有重開機時，要靠上面逐一比對 w3wp 的啟動時間）
$NoRebootSinceInstall = $false
if ($netInstallTime) {
    $patch.Add('')
    if ($CompletedAtBoot) {
        $patch.Add(('.NET 更新在開機時完成安裝（開機 {0}，安裝紀錄 {1}）：開機後啟動的 w3wp 都是新版' -f (Format-Time $lastBoot), (Format-Time $netInstallTime)))
    } elseif ($lastBoot -and $lastBoot -gt $netInstallTime) {
        $patch.Add(('.NET 更新安裝於 {0}，之後已重開機（{1}）' -f (Format-Time $netInstallTime), (Format-Time $lastBoot)))
    } else {
        $NoRebootSinceInstall = $true
        $patch.Add(('.NET 更新安裝於 {0}，之後還沒重開機：已逐一比對執行中 w3wp 的啟動時間（上面）；保險起見請排重開機' -f (Format-Time $netInstallTime)))
    }
}
[void](Write-TextFile $patch '01_修補狀態.txt')

# =====================================================================
Write-Section '2. IIS 站台與設定'
# =====================================================================
$siteRows = New-Object System.Collections.Generic.List[object]
$poolRows = New-Object System.Collections.Generic.List[object]
$W3CLogDirs = New-Object System.Collections.Generic.List[string]
$WebRoots = New-Object System.Collections.Generic.List[string]
$TempAspNetRoots = New-Object System.Collections.Generic.List[string]
$AncmApps = New-Object System.Collections.Generic.List[object]
$logInUtf8 = $true

if ($iis) {
    $logNode = Get-AhcSection '/configuration/system.applicationHost/log'
    if ($logNode -and $logNode.GetAttribute('logInUTF8') -eq 'false') {
        $logInUtf8 = $false
        Add-Coverage 'IIS log 不是 UTF-8（logInUTF8=false）：用系統碼頁讀；碼頁裡沒有的字元會被記成 ?，以「路徑含 ?」的規則補找'
    }
    if ($logNode -and $logNode.GetAttribute('centralLogFileMode') -eq 'CentralW3C') {
        $c = $logNode.SelectSingleNode('centralW3CLogFile')
        $cd = '%SystemDrive%\inetpub\logs\LogFiles'
        if ($c -and $c.GetAttribute('directory')) { $cd = $c.GetAttribute('directory') }
        $W3CLogDirs.Add((Join-Path ([Environment]::ExpandEnvironmentVariables($cd)) 'W3SVC'))
    }

    $sitesNode = Get-AhcSection '/configuration/system.applicationHost/sites'
    $defLogDir = '%SystemDrive%\inetpub\logs\LogFiles'
    $defPool = 'DefaultAppPool'
    $siteNodes = @()
    if ($sitesNode) {
        $sdLog = $sitesNode.SelectSingleNode('siteDefaults/logFile')
        if ($sdLog -and $sdLog.GetAttribute('directory')) { $defLogDir = $sdLog.GetAttribute('directory') }
        $ad = $sitesNode.SelectSingleNode('applicationDefaults')
        if ($ad -and $ad.GetAttribute('applicationPool')) { $defPool = $ad.GetAttribute('applicationPool') }
        $siteNodes = @($sitesNode.SelectNodes('site'))
    }

    foreach ($s in $siteNodes) {
        $sid = $s.GetAttribute('id'); $sname = $s.GetAttribute('name')
        $logDir = $defLogDir
        $lf = $s.SelectSingleNode('logFile')
        if ($lf -and $lf.GetAttribute('directory')) { $logDir = $lf.GetAttribute('directory') }
        $siteLogDir = Join-Path ([Environment]::ExpandEnvironmentVariables($logDir)) ('W3SVC' + $sid)
        if (-not $W3CLogDirs.Contains($siteLogDir)) { $W3CLogDirs.Add($siteLogDir) }
        $bind = @(foreach ($b in $s.SelectNodes('bindings/binding')) { '{0} {1}' -f $b.GetAttribute('protocol'), $b.GetAttribute('bindingInformation') }) -join '; '
        $sitePool = $defPool
        $sad = $s.SelectSingleNode('applicationDefaults')
        if ($sad -and $sad.GetAttribute('applicationPool')) { $sitePool = $sad.GetAttribute('applicationPool') }
        foreach ($app in $s.SelectNodes('application')) {
            $pool = $app.GetAttribute('applicationPool')
            if (-not $pool) { $pool = $sitePool }
            foreach ($vd in $app.SelectNodes('virtualDirectory')) {
                $pp = [Environment]::ExpandEnvironmentVariables($vd.GetAttribute('physicalPath'))
                if ($pp -and -not $WebRoots.Contains($pp)) { $WebRoots.Add($pp) }
                # allowSubDirConfig="false"：IIS 不讀這個虛擬目錄底下子資料夾的 web.config（CVE-2026-105519 的判斷用）
                $asd = $vd.GetAttribute('allowSubDirConfig')
                foreach ($dn in @($app.SelectSingleNode('virtualDirectoryDefaults'), $s.SelectSingleNode('virtualDirectoryDefaults'), $sitesNode.SelectSingleNode('virtualDirectoryDefaults'))) {
                    if (-not $asd -and $dn) { $asd = $dn.GetAttribute('allowSubDirConfig') }
                }
                if (-not $asd) { $asd = 'true' }
                $siteRows.Add([pscustomobject]@{
                    SiteId = $sid; Site = $sname; Bindings = $bind; AppPath = $app.GetAttribute('path')
                    VirtualDir = $vd.GetAttribute('path'); PhysicalPath = $pp; AppPool = $pool; LogDir = $siteLogDir; AllowSubDirConfig = $asd
                })
            }
        }
    }
    if ($siteRows.Count -eq 0) {
        Add-Coverage '讀到 IIS 設定，但找不到任何站台：站台、IIS log、網站目錄的檢查都沒做'
        Add-Finding '黃' '資料不完整' '讀到 IIS 設定，但找不到任何站台：站台、IIS log、網站目錄的檢查都沒做' ''
    }

    $poolsNode = Get-AhcSection '/configuration/system.applicationHost/applicationPools'
    $poolDef = $null
    if ($poolsNode) { $poolDef = $poolsNode.SelectSingleNode('applicationPoolDefaults') }
    # 屬性有寫就用（空字串也是值：managedRuntimeVersion="" 是「沒有 Managed 程式碼」），沒寫才看預設
    function Get-PoolAttr($node, [string]$attr, [string]$sub, [string]$fallback) {
        $n = $node; $d = $poolDef
        if ($sub) {
            $n = $node.SelectSingleNode($sub)
            $d = $null; if ($poolDef) { $d = $poolDef.SelectSingleNode($sub) }
        }
        if ($n -and $n.HasAttribute($attr)) { return $n.GetAttribute($attr) }
        if ($d -and $d.HasAttribute($attr)) { return $d.GetAttribute($attr) }
        return $fallback
    }
    $poolNodes = @()
    if ($poolsNode) { $poolNodes = @($poolsNode.SelectNodes('add')) }
    foreach ($p in $poolNodes) {
        $idType = Get-PoolAttr $p 'identityType' 'processModel' 'ApplicationPoolIdentity'
        $user = ''
        if ($idType -eq 'SpecificUser') { $user = Get-PoolAttr $p 'userName' 'processModel' '' }
        $rv = Get-PoolAttr $p 'managedRuntimeVersion' '' 'v4.0'
        if ($rv -eq '') { $rv = '（沒有 Managed 程式碼）' }
        $poolRows.Add([pscustomobject]@{
            AppPool = $p.GetAttribute('name'); RuntimeVersion = $rv
            Enable32Bit = (Get-PoolAttr $p 'enable32BitAppOnWin64' '' 'false')
            PipelineMode = (Get-PoolAttr $p 'managedPipelineMode' '' 'Integrated')
            IdentityType = $idType; UserName = $user
            LoadUserProfile = (Get-PoolAttr $p 'loadUserProfile' 'processModel' 'false')
        })
    }

    # 全域模組：IIS 後門常以原生模組常駐
    $modRows = New-Object System.Collections.Generic.List[object]
    $stdModDirRx = [regex]::new('\\(System32|SysWOW64)\\inetsrv\\|\\Microsoft\.NET\\|\\Program Files( \(x86\))?\\IIS\\', 'IgnoreCase')
    $sigText = @{ microsoft = '微軟（有效）'; other = '其他發行者（有效）'; invalid = '沒有簽章或內容被改過'; unverifiable = '無法驗證'; missing = '檔案不存在'; unknown = '無法檢查（見摘要）' }
    $modsNode = Get-AhcSection '/configuration/system.webServer/globalModules'
    $modNodes = @()
    if ($modsNode) { $modNodes = @($modsNode.SelectNodes('add')) }
    foreach ($m in $modNodes) {
        $raw = $m.GetAttribute('image'); $mname = $m.GetAttribute('name'); $pre = $m.GetAttribute('preCondition')
        # 32 位元的 w3wp 從 SysWOW64、Program Files (x86) 載入同一個設定：兩個位置的檔都看
        # （只有 Windows 目錄底下的 System32 會被轉到 SysWOW64，別的資料夾叫 System32 的不會）
        $img64 = [Environment]::ExpandEnvironmentVariables($raw)
        $img32 = $img64
        $sys32 = $env:WINDIR.TrimEnd('\') + '\System32\'
        if ($img64.StartsWith($sys32, [StringComparison]::OrdinalIgnoreCase)) { $img32 = $env:WINDIR.TrimEnd('\') + '\SysWOW64\' + $img64.Substring($sys32.Length) }
        elseif ($raw -match '(?i)%ProgramFiles%' -and ${env:ProgramFiles(x86)}) { $img32 = [Environment]::ExpandEnvironmentVariables(($raw -ireplace '%ProgramFiles%', ${env:ProgramFiles(x86)})) }
        # 只給 32 位元的看 32 位元路徑、只給 64 位元的看 64 位元路徑（路徑寫死時兩者相同）；兩種都適用的，32 位元的複本存在才另外看
        if ($pre -match '(?i)bitness32') { $cands = @($img32) }
        elseif ($pre -match '(?i)bitness64') { $cands = @($img64) }
        else {
            $cands = @($img64)
            if ($img32 -ne $img64 -and (Test-Path -LiteralPath $img32)) { $cands += $img32 }
        }
        foreach ($img in $cands) {
            if (Test-RemotePath $img) {
                # 網路路徑上的模組：不去讀（會用執行者的身分連到那台主機）
                Add-Finding '黃' 'IIS 設定' ("全域模組 {0} 在網路路徑上（沒有去讀，請確認是誰登錄的）：{1}" -f $mname, $img) '02_IIS全域模組.csv'
                $modRows.Add([pscustomobject]@{ Name = (Format-Cell $mname 200); Image = $img; PreCondition = $pre; Created = ''; Modified = ''; Signature = '網路路徑（沒有去讀）'; SignatureStatus = ''; Flag = '黃' })
                continue
            }
            $flag = ''; $created = ''; $modified = ''; $recent = $false
            $std = $stdModDirRx.IsMatch($img)
            $sigState = 'missing'   # 檔案不存在：IIS 也載入不了
            $sigStatus = ''
            if ($img -and (Test-Path -LiteralPath $img)) {
                $sigState = Get-SignatureState $img
                $sigStatus = $script:LastSigStatus
                $fi = Get-Item -LiteralPath $img -Force
                $created = Format-Time $fi.CreationTime; $modified = Format-Time $fi.LastWriteTime
                $recent = ($fi.CreationTime -ge $ExposureStart -or $fi.LastWriteTime -ge $ExposureStart)
            }
            # Windows Update 換掉的系統檔是新的，但有微軟簽章：沒有簽章或簽章無效的才可疑；有效的第三方簽章、放錯位置的列黃
            if ($sigState -eq 'invalid' -and $std) {
                $flag = '紅'
                Add-Finding '紅' 'IIS 設定' ("IIS 內建位置的全域模組 {0} 沒有有效簽章，可能被換掉：{1}（建立 {2}、修改 {3}）" -f $mname, $img, $created, $modified) '02_IIS全域模組.csv'
            } elseif ($sigState -eq 'invalid' -and $recent) {
                $flag = '紅'
                Add-Finding '紅' 'IIS 設定' ("全域模組 {0} 是 12/8 之後新增或修改的，而且沒有有效簽章：{1}（建立 {2}、修改 {3}）" -f $mname, $img, $created, $modified) '02_IIS全域模組.csv'
            } elseif ($sigState -eq 'invalid') {
                $flag = '黃'
                Add-Finding '黃' 'IIS 設定' ("全域模組 {0} 沒有有效簽章、也不在 IIS 的安裝位置（{1}）：請確認是已知套件" -f $mname, $img) '02_IIS全域模組.csv'
            } elseif ($sigState -eq 'unverifiable') {
                # 驗證不了（例如信任鏈、讀不到）不等於被換掉：列黃，附上狀態原文
                $flag = '黃'
                Add-Finding '黃' 'IIS 設定' ("全域模組 {0} 的簽章無法驗證（{1}）：{2}" -f $mname, $sigStatus, $img) '02_IIS全域模組.csv'
            } elseif ($sigState -eq 'other' -and $std) {
                $flag = '黃'
                Add-Finding '黃' 'IIS 設定' ("第三方全域模組 {0} 放在 IIS 內建位置（有效簽章，但不是微軟）：請確認是已知套件：{1}" -f $mname, $img) '02_IIS全域模組.csv'
            } elseif ($sigState -eq 'other') {
                $flag = '黃'
                Add-Finding '黃' 'IIS 設定' ("全域模組 {0} 不在 IIS 的安裝位置、簽章不是微軟（{1}）：請確認是已知套件" -f $mname, $img) '02_IIS全域模組.csv'
            } elseif ($sigState -eq 'microsoft' -and -not $std) {
                $flag = '黃'
                Add-Finding '黃' 'IIS 設定' ("全域模組 {0} 有微軟簽章，但不在 IIS 的安裝位置（{1}）：請確認是誰登錄的" -f $mname, $img) '02_IIS全域模組.csv'
            }
            $modRows.Add([pscustomobject]@{ Name = (Format-Cell $mname 200); Image = $img; PreCondition = $pre; Created = $created; Modified = $modified; Signature = $sigText[$sigState]; SignatureStatus = $sigStatus; Flag = $flag })
        }
    }
    [void](Export-Rows $modRows '02_IIS全域模組.csv')

    $ahc = Get-Item -LiteralPath $ahcPath
    if ($ahc.LastWriteTime -ge $ExposureStart) {
        Add-Finding '黃' 'IIS 設定' ("applicationHost.config 在 {0} 被改過：確認是不是你們改的（變更前的版本在 inetpub\history）" -f (Format-Time $ahc.LastWriteTime)) '02_IIS站台.csv'
    }
    $hist = @(Get-ChildItem "$env:SystemDrive\inetpub\history" -Directory -ErrorAction SilentlyContinue | Where-Object { $_.CreationTime -ge $Since })
    if ($hist.Count -gt 0) {
        Add-Coverage ('IIS 設定歷史（inetpub\history）期間內有 {0} 份：{1}' -f $hist.Count, (($hist | ForEach-Object { $_.CreationTime.ToString('MM-dd HH:mm', $Inv) }) -join '、'))
    }
}
[void](Export-Rows $siteRows '02_IIS站台.csv')
[void](Export-Rows $poolRows '02_IIS集區.csv')

# HTTP/2（iis2bleed 的條件之一；修補在 Windows 累積更新）
$httpParams = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue
$h2 = '預設（TLS 上啟用）'
if ($httpParams -and $null -ne $httpParams.EnableHttp2Tls) { $h2 = 'EnableHttp2Tls=' + $httpParams.EnableHttp2Tls }
Add-Coverage "HTTP/2 設定：$h2（iis2bleed 的條件之一；它的修補在 Windows 累積更新）"

# web.config：只看有沒有，不輸出任何值
$cfgRows = @()
$cfgFiles = @(
    "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\Config\machine.config",
    "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\Config\web.config",
    "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\Config\machine.config",
    "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\Config\web.config"
) + @($WebRoots | ForEach-Object { Join-Path $_ 'web.config' })
$CfgProblems = New-Object System.Collections.Generic.List[string]
# 設定區段可以用 configSource 放在另一個檔：ASP.NET 只接受設定檔所在資料夾（或子資料夾）裡的相對路徑。
# 指到外面、在網路路徑上、或路徑上有連結（reparse point，可能轉到網路路徑，讀了會用執行者的身分連過去）的都不讀：
# 回傳 $null，原因記在 $CfgProblems（判斷規則見 Resolve-SafeChild）
function Get-CfgSourcePath([string]$CfgPath, [string]$Src) {
    $p = Resolve-SafeChild (Split-Path $CfgPath -Parent) $Src
    if (-not $p) { $CfgProblems.Add(('{0}：configSource（{1}）{2}，沒有去讀' -f $CfgPath, (Limit-Text $Src 120), $script:UnsafeWhy)) }
    return $p
}
function Get-CfgSections($Doc, [string]$Name, [string]$CfgPath) {
    foreach ($n in @($Doc.SelectNodes("//*[local-name()='$Name']"))) {
        $src = $n.GetAttribute('configSource')
        if (-not $src) { $n; continue }
        $p = Get-CfgSourcePath $CfgPath $src
        if (-not $p) { continue }
        try { (Read-XmlSafe -Path $p).DocumentElement }
        catch { $CfgProblems.Add(('{0}：{1} 放在另一個檔（{2}），讀不到（{3}）' -f $CfgPath, $Name, $p, (Limit-Text $_.Exception.Message 80))) }
    }
}
foreach ($cf in $cfgFiles) {
    if (-not (Test-Path -LiteralPath $cf)) { continue }
    $txt = ''
    try { $txt = [System.IO.File]::ReadAllText($cf) } catch {
        $CfgProblems.Add(('{0}：讀不到（{1}）' -f $cf, (Limit-Text $_.Exception.Message 80))); continue
    }
    # 用 XML 讀（註解掉的設定不算、&quot; 之類會解開、configSource 指到的檔也讀）；XML 壞掉時才退回字串比對
    $hasKey = $false; $tempDir = ''; $tf = ''; $app = $null; $cx = $null
    try { $cx = Read-XmlSafe -Text $txt } catch { Add-Coverage ('{0} 不是正確的 XML（{1}）：改用字串比對' -f $cf, (Limit-Text $_.Exception.Message 80)) }
    if ($cx) {
        foreach ($n in @(Get-CfgSections $cx 'machineKey' $cf)) {
            if ($n -and $n.GetAttribute('validationKey') -match '^(?!AutoGenerate)[0-9A-Fa-f]{16,}') { $hasKey = $true }
        }
        foreach ($n in @(Get-CfgSections $cx 'compilation' $cf)) {
            if ($n -and -not $tempDir) { $tempDir = $n.GetAttribute('tempDirectory') }
        }
        $hr = $cx.SelectSingleNode('//*[local-name()="httpRuntime"]')
        if ($hr) { $tf = $hr.GetAttribute('targetFramework') }
        foreach ($n in @(Get-CfgSections $cx 'aspNetCore' $cf)) {
            if ($n -and -not $app) { $app = [pscustomobject]@{ Root = (Split-Path $cf -Parent); ProcessPath = $n.GetAttribute('processPath'); Arguments = $n.GetAttribute('arguments') } }
        }
    } else {
        $hasKey = [regex]::IsMatch($txt, '<machineKey[^>]*validationKey="(?!AutoGenerate)[0-9A-Fa-f]{16,}', 'IgnoreCase')
        $m = [regex]::Match($txt, 'tempDirectory\s*=\s*["'']([^"'']+)["'']', 'IgnoreCase')
        if ($m.Success) { $tempDir = $m.Groups[1].Value }
        $m2 = [regex]::Match($txt, '<httpRuntime[^>]*targetFramework="([^"]+)"', 'IgnoreCase')
        if ($m2.Success) { $tf = $m2.Groups[1].Value }
        $m3 = [regex]::Match($txt, '<aspNetCore\b[^>]*>', 'IgnoreCase')
        if ($m3.Success) {
            $app = [pscustomobject]@{
                Root = (Split-Path $cf -Parent)
                ProcessPath = ([regex]::Match($m3.Value, '\sprocessPath\s*=\s*["'']([^"'']*)["'']', 'IgnoreCase')).Groups[1].Value
                Arguments = ([regex]::Match($m3.Value, '\sarguments\s*=\s*["'']([^"'']*)["'']', 'IgnoreCase')).Groups[1].Value
            }
        }
    }
    if ($tempDir) {
        $tempDir = [Environment]::ExpandEnvironmentVariables($tempDir)
        # 網路路徑：不去讀（會用執行者的身分連到那台主機）
        if (Test-RemotePath $tempDir) { $CfgProblems.Add(('{0}：tempDirectory 在網路路徑上（{1}），裡面的編譯產物沒有檢查' -f $cf, $tempDir)) }
        elseif (-not $TempAspNetRoots.Contains($tempDir)) { $TempAspNetRoots.Add($tempDir) }
    }
    # ASP.NET Core 網站要 w3wp 啟動的程式（判斷 w3wp 的子程序用）
    $ancm = ''
    if ($app) {
        $AncmApps.Add($app)
        $ancm = Format-Cell (('{0} {1}' -f $app.ProcessPath, $app.Arguments).Trim()) 300 -Secret
    }
    $fi = Get-Item -LiteralPath $cf
    $cfgRows += [pscustomobject]@{
        File = $cf; LastWriteTime = $fi.LastWriteTime; ExplicitMachineKey = $hasKey
        TempDirectory = $tempDir; HttpRuntimeTargetFramework = $tf; AspNetCoreLaunch = $ancm
    }
    if ($fi.LastWriteTime -ge $ExposureStart -and $cf -like '*\web.config' -and $cf -notlike "$env:WINDIR*") {
        Add-Finding '黃' 'IIS 設定' ("$cf 在 {0} 被改過：確認是佈署或你們改的" -f (Format-Time $fi.LastWriteTime)) '02_web.config.csv'
    }
}

# ---- CVE-2026-105519 的前提：ASP.NET Forms 驗證＋設定檔的存取限制（web.config 的 authorization）----
# 列出符合的應用程式，並記下各路徑擋不擋沒登入的人：IIS log 的「沒登入卻打開要登入的頁面」要用。
# 前提是資安廠商引述 MSRC 的說法；只靠程式檢查登入的應用程式不在已知前提內，但 Microsoft 沒說一定沒事。
# 路徑一律用「站台層」的網址路徑比對：小寫、用 /、前後不帶 /（'' 是站台的根目錄）。
# 判斷用的是執行當下的設定：設定改過的話，之前的 log 可能判錯（明細會寫出依據的設定檔與修改時間）
$MaxSubCfg = 300; $MaxCfgDepth = 10; $MaxCfgDirs = 20000
function Join-Url([string]$A, [string]$B) {
    $a = $A.Replace('\', '/').Trim('/'); $b = $B.Replace('\', '/').Trim('/')
    if (-not $a) { return $b.ToLowerInvariant() }
    if (-not $b) { return $a.ToLowerInvariant() }
    return ($a + '/' + $b).ToLowerInvariant()
}
function Get-SegCount([string]$Url) { if (-not $Url) { return 0 }; return $Url.Split('/').Count }
# Url 在不在 Prefix 底下（含相同）
function Test-UrlUnder([string]$Url, [string]$Prefix) { return ($Prefix -eq '' -or $Url -eq $Prefix -or $Url.StartsWith($Prefix + '/')) }
# 路徑現在的狀態：file、dir、link（連結，不跟著走）、absent（不存在）、error（讀不到，不能當成不存在）
function Get-PathState([string]$Path) {
    try {
        $a = [System.IO.File]::GetAttributes($Path)
        if (($a -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return 'link' }
        if (($a -band [System.IO.FileAttributes]::Directory) -ne 0) { return 'dir' }
        return 'file'
    } catch {
        $ie = $_.Exception
        while ($ie.InnerException) { $ie = $ie.InnerException }
        if ($ie -is [System.IO.FileNotFoundException] -or $ie -is [System.IO.DirectoryNotFoundException]) { return 'absent' }
        return 'error'
    }
}
# 網站目錄的實體路徑：磁碟根目錄（D:\）要留著反斜線（D: 是「那顆磁碟的目前資料夾」），其他的拿掉結尾的反斜線
function Format-PhysPath([string]$Path) {
    $p = [string]$Path
    if ($p -match '^[A-Za-z]:\\+$') { return $p.Substring(0, 3) }
    return $p.TrimEnd('\')
}
# 預設文件（IIS 的 defaultDocument）：沒讀到設定時用 IIS 的預設清單
$IisDefaultDocs = @('default.htm', 'default.asp', 'index.htm', 'index.html', 'iisstart.htm', 'default.aspx')
function New-DefDocState($From) {
    $s = [pscustomobject]@{ Enabled = $true; Files = (New-Object System.Collections.Generic.List[string]) }
    if ($From) { $s.Enabled = $From.Enabled; $s.Files.AddRange([string[]]$From.Files.ToArray()) } else { $s.Files.AddRange([string[]]$IisDefaultDocs) }
    return $s
}
# 套用一段 defaultDocument 設定：enabled、clear、remove；下層加的檔排在前面（IIS 對預設文件清單的做法）
function Update-DefDocs($State, $Node) {
    if (-not $Node) { return }
    $en = [string]$Node.GetAttribute('enabled')
    if ($en) { $State.Enabled = ($en -ne 'false') }
    $files = $Node.SelectSingleNode("*[local-name()='files']")
    if (-not $files) { return }
    $adds = New-Object System.Collections.Generic.List[string]
    foreach ($c in @($files.ChildNodes)) {
        if ($c.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
        $v = ([string]$c.GetAttribute('value')).Trim().ToLowerInvariant()
        if ($c.LocalName -eq 'clear') { $State.Files.Clear(); $adds.Clear() }
        elseif ($c.LocalName -eq 'remove') { [void]$State.Files.Remove($v); [void]$adds.Remove($v) }
        elseif ($c.LocalName -eq 'add' -and $v -and -not $adds.Contains($v)) { [void]$State.Files.Remove($v); $adds.Add($v) }
    }
    $State.Files.InsertRange(0, [string[]]$adds.ToArray())
}
# 設定區段放在另一個檔（configSource）時照著讀；讀的是哪個檔記在 $script:LastCfgFile（明細的依據、修改時間用）
function Resolve-CfgNode($Node, [string]$CfgPath) {
    $script:LastCfgFile = ''
    if (-not $Node) { return $null }
    $src = $Node.GetAttribute('configSource')
    if (-not $src) { return $Node }
    $p = Get-CfgSourcePath $CfgPath $src
    if (-not $p) { return $null }
    try { $d = (Read-XmlSafe -Path $p).DocumentElement; $script:LastCfgFile = $p; return $d }
    catch { $CfgProblems.Add(('{0}：{1} 放在另一個檔（{2}），讀不到（{3}）' -f $CfgPath, $Node.LocalName, $p, (Limit-Text $_.Exception.Message 80))); return $null }
}
function Split-List([string]$Text) { return @(([string]$Text) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
# ASP.NET 的規則（system.web/authorization）：allow、deny 照順序留下
function Get-AspRules($Auth) {
    $out = New-Object System.Collections.Generic.List[object]
    if (-not $Auth) { return ,$out }
    foreach ($r in @($Auth.ChildNodes)) {
        if ($r.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
        $k = $r.LocalName.ToLowerInvariant()
        if ($k -ne 'allow' -and $k -ne 'deny') { continue }
        $out.Add([pscustomobject]@{ Op = $k; Access = $k; Users = @(Split-List $r.GetAttribute('users')); Roles = [string]$r.GetAttribute('roles')
            Verbs = @(Split-List $r.GetAttribute('verbs') | ForEach-Object { $_.ToUpperInvariant() }) })
    }
    return ,$out
}
# IIS URL 授權（system.webServer/security/authorization）：add、remove、clear 照順序留下
function Get-IisRules($Auth) {
    $out = New-Object System.Collections.Generic.List[object]
    if (-not $Auth) { return ,$out }
    foreach ($r in @($Auth.ChildNodes)) {
        if ($r.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
        $k = $r.LocalName.ToLowerInvariant()
        if ($k -notin 'add', 'remove', 'clear') { continue }
        $acc = ([string]$r.GetAttribute('accessType')).ToLowerInvariant()
        $out.Add([pscustomobject]@{ Op = $k; Access = $acc; Users = @(Split-List $r.GetAttribute('users')); Roles = [string]$r.GetAttribute('roles')
            Verbs = @(Split-List $r.GetAttribute('verbs') | ForEach-Object { $_.ToUpperInvariant() }) })
    }
    return ,$out
}
# 這條規則管不管得到沒登入的人（users 有 ? 或 *；只寫 roles、具名帳號的管不到）用這個 HTTP 方法的請求
function Test-RuleAnon($Rule, [string]$Method) {
    if (-not ($Rule.Users -contains '?' -or $Rule.Users -contains '*')) { return $false }
    if (@($Rule.Verbs).Count -gt 0 -and $Rule.Verbs -notcontains $Method) { return $false }
    return $true
}
function Get-RuleKey($Rule) { return ('{0}|{1}|{2}' -f ((@($Rule.Users) -join ',').ToLowerInvariant()), ([string]$Rule.Roles).ToLowerInvariant(), (@($Rule.Verbs) -join ',')) }
function Format-Rules($Rules) {
    return (@(foreach ($r in $Rules) {
        $t = $r.Access
        if ($r.Op -in 'remove', 'clear') { $t = $r.Op }
        if (@($r.Users).Count) { $t += ' ' + (@($r.Users) -join ',') }
        if ($r.Roles) { $t += ' roles=' + $r.Roles }
        if (@($r.Verbs).Count) { $t += ' verbs=' + (@($r.Verbs) -join ',') }
        $t
    }) -join '、')
}
$script:LevelOrder = 0
# 一個設定檔裡各層（設定檔所在資料夾本身、各個 <location path>）的存取規則與驗證方式，加進 $Ctx.Levels。
# DirUrl：設定檔所在資料夾的站台層網址路徑；App：設定檔所屬的應用程式；Time：設定檔的修改時間
# （規則放在 configSource 指到的檔時，依據與時間用那個檔的）
function Add-CfgLevels($Ctx, $Doc, [string]$CfgPath, [string]$DirUrl, [string]$Label, $App, $Time, [bool]$IsAppRoot) {
    $root = $Doc.DocumentElement
    if (-not $root) { return }
    $depth = Get-SegCount $DirUrl
    $items = New-Object System.Collections.Generic.List[object]
    $items.Add([pscustomobject]@{ Prefix = $DirUrl; Node = $root; Where = $Label; NoInherit = $false; IsDot = $true })
    foreach ($l in @($root.SelectNodes("*[local-name()='location']"))) {
        $p = ([string]$l.GetAttribute('path')).Trim().Replace('\', '/').Trim('/')
        $dot = ($p -eq '' -or $p -eq '.')
        $w = $Label
        if (-not $dot) { $w = '{0} <location {1}>' -f $Label, $p } else { $p = '' }
        $items.Add([pscustomobject]@{ Prefix = (Join-Url $DirUrl $p); Node = $l; Where = $w; NoInherit = ($l.GetAttribute('inheritInChildApplications') -eq 'false'); IsDot = $dot })
    }
    $xpaths = [ordered]@{
        asp = "*[local-name()='system.web']/*[local-name()='authorization']"
        iis = "*[local-name()='system.webServer']/*[local-name()='security']/*[local-name()='authorization']"
        auth = "*[local-name()='system.web']/*[local-name()='authentication']"
    }
    foreach ($it in $items) {
        $script:LevelOrder++
        foreach ($kind in @($xpaths.Keys)) {
            # 驗證方式只在應用程式那一層有效：應用程式根目錄的設定檔本身（含 <location path=".">），或 <location> 指到的應用程式
            if ($kind -eq 'auth' -and $it.IsDot -and -not $IsAppRoot) { continue }
            $raw = $it.Node.SelectSingleNode($xpaths[$kind])
            if (-not $raw) { continue }
            $node = Resolve-CfgNode $raw $CfgPath
            $file = $script:LastCfgFile
            if (-not $node) { continue }
            $where = $it.Where; $t = $Time
            if ($file) { $where += '（' + [System.IO.Path]::GetFileName($file) + '）'; try { $t = [System.IO.File]::GetLastWriteTime($file) } catch { } }
            $lv = [ordered]@{ Kind = $kind; Prefix = $it.Prefix; Seg = (Get-SegCount $it.Prefix); Depth = $depth; Order = $script:LevelOrder; App = $App; NoInherit = $it.NoInherit; Time = $t; Where = $where }
            if ($kind -eq 'auth') {
                $login = ''
                $fn = $node.SelectSingleNode("*[local-name()='forms']")
                if ($fn) { $login = [string]$fn.GetAttribute('loginUrl') }
                $lv.Mode = [string]$node.GetAttribute('mode'); $lv.LoginUrl = $login
            } else {
                if ($kind -eq 'asp') { $rules = Get-AspRules $node } else { $rules = Get-IisRules $node; $lv.Where = $where + '（IIS URL 授權）' }
                if ($rules.Count -eq 0) { continue }
                $lv.Rules = $rules
            }
            $Ctx.Levels.Add([pscustomobject]$lv)
        }
    }
}
# 這一層的設定給不給這個應用程式。inheritInChildApplications="false" 的只給目標路徑所屬的應用程式（App 在建好站台資料後改成它）
function Test-LevelFor($Level, $App) { return (-not $Level.NoInherit -or [object]::ReferenceEquals($Level.App, $App)) }
# 網址路徑屬於哪個應用程式：路徑最長的那一個（Apps 依網址長度由長到短排）
function Find-App($Ctx, [string]$Url) {
    foreach ($a in $Ctx.Apps) { if (Test-UrlUnder $Url $a.AppUrl) { return $a } }
    return $null
}
# 登入頁（ASP.NET 自動放行，不必另外設定）相對於應用程式根目錄的路徑（'' 是應用程式根目錄），沒寫是 login.aspx。
# 寫成完整網址（https://…）時 ASP.NET 不會自動放行（要另外用 <location> 開放），回傳 $null
function Get-LoginRel([string]$LoginUrl, [string]$AppUrl) {
    $u = ([string]$LoginUrl).Trim()
    if (-not $u) { $u = 'login.aspx' }
    if ($u -match '^[a-zA-Z][a-zA-Z0-9+.-]*:' -or $u.StartsWith('//')) { return $null }
    $u = ($u -split '\?')[0].Replace('\', '/')
    if ($u.StartsWith('~')) { return $u.TrimStart('~').Trim('/').ToLowerInvariant() }
    if ($u.StartsWith('/')) {
        $p = $u.Trim('/').ToLowerInvariant()
        if (-not $AppUrl) { return $p }
        if ($p -eq $AppUrl) { return '' }
        if ($p.StartsWith($AppUrl + '/')) { return $p.Substring($AppUrl.Length + 1) }
        return $null
    }
    return $u.Trim('/').ToLowerInvariant()
}
# 應用程式實際的驗證方式與登入頁：從最接近的設定往上找，Mode、LoginUrl 各自找（子應用程式只寫了 mode 時，登入頁照上層）
function Resolve-AppAuth($Ctx, $App) {
    $cands = @($Ctx.Levels | Where-Object { $_.Kind -eq 'auth' -and (Test-UrlUnder $App.AppUrl $_.Prefix) -and (Test-LevelFor $_ $App) } |
        Sort-Object @{ Expression = 'Seg'; Descending = $true }, @{ Expression = 'Depth'; Descending = $true }, @{ Expression = 'Order'; Descending = $false })
    $mode = ''; $login = ''
    foreach ($c in $cands) {
        if (-not $mode -and $c.Mode) { $mode = $c.Mode }
        if (-not $login -and $c.LoginUrl) { $login = $c.LoginUrl }
    }
    $App.Mode = $mode; $App.LoginUrl = $login
    $App.Forms = ($mode -eq 'Forms')
    $App.LoginRel = Get-LoginRel $login $App.AppUrl
}
# ASP.NET：從最接近的層往上，每一層照順序，第一條管得到沒登入的人的規則決定。同一個路徑上，
# 子資料夾自己的 web.config 比上層的 <location> 優先。都沒有就是允許（.NET 預設 allow *）
function Get-AspDecision($Ctx, [string]$Url, $App, [string]$Method) {
    $levels = @($Ctx.Levels | Where-Object { $_.Kind -eq 'asp' -and (Test-UrlUnder $Url $_.Prefix) -and (Test-LevelFor $_ $App) } |
        Sort-Object @{ Expression = 'Seg'; Descending = $true }, @{ Expression = 'Depth'; Descending = $true }, @{ Expression = 'Order'; Descending = $false })
    foreach ($lv in $levels) {
        foreach ($r in $lv.Rules) { if (Test-RuleAnon $r $Method) { return [pscustomobject]@{ Decision = $r.Access; Level = $lv } } }
    }
    return [pscustomobject]@{ Decision = 'allow'; Level = $null }
}
# IIS URL 授權：規則從伺服器、站台一路累積到這個路徑（clear 清掉、remove 拿掉），最後 Deny 優先；
# 沒有 Allow 管得到沒登入的人就是擋。讀不到伺服器層的設定時，用 IIS 的預設（Allow *）
function Get-IisDecision($Ctx, [string]$Url, $App, [string]$Method) {
    $levels = @($Ctx.Levels | Where-Object { $_.Kind -eq 'iis' -and (Test-UrlUnder $Url $_.Prefix) -and (Test-LevelFor $_ $App) } | Sort-Object Seg, Depth, Order)
    if ($levels.Count -eq 0) { return [pscustomobject]@{ Decision = 'allow'; Level = $null } }
    $eff = New-Object System.Collections.Generic.List[object]
    if (-not $Ctx.HasServerIis) { $eff.Add([pscustomobject]@{ Op = 'add'; Access = 'allow'; Users = @('*'); Roles = ''; Verbs = @(); Level = $null }) }
    foreach ($lv in $levels) {
        foreach ($r in $lv.Rules) {
            if ($r.Op -eq 'clear') { $eff.Clear(); continue }
            if ($r.Op -eq 'remove') {
                $k = Get-RuleKey $r
                # List[object] 不能直接包 @(...)：部分 Windows PowerShell 5.1（例如 5.1.26100）會丟「引數類型不相容」
                foreach ($e in $eff.ToArray()) { if ((Get-RuleKey $e) -eq $k) { [void]$eff.Remove($e) } }
                continue
            }
            $eff.Add([pscustomobject]@{ Op = 'add'; Access = $r.Access; Users = $r.Users; Roles = $r.Roles; Verbs = $r.Verbs; Level = $lv })
        }
    }
    $allow = $null
    foreach ($e in $eff) {
        if (-not (Test-RuleAnon $e $Method)) { continue }
        if ($e.Access -eq 'deny') { return [pscustomobject]@{ Decision = 'deny'; Level = $e.Level } }
        if (-not $allow) { $allow = $e }
    }
    if ($allow) { return [pscustomobject]@{ Decision = 'allow'; Level = $allow.Level } }
    return [pscustomobject]@{ Decision = 'deny'; Level = $levels[-1] }
}
# 沒登入的人用這個方法打開這個網址：ASP.NET 和 IIS URL 授權都要過
function Get-AnonAccess($Ctx, [string]$Url, $App, [string]$Method) {
    $a = Get-AspDecision $Ctx $Url $App $Method
    if ($a.Decision -eq 'deny') { return $a }
    $i = Get-IisDecision $Ctx $Url $App $Method
    if ($i.Decision -eq 'deny') { return $i }
    if ($a.Level) { return $a }
    return $i
}
# 應用程式裡有沒有擋沒登入的人的路徑。只有「會擋人」的規則（ASP.NET 的 deny；IIS 的 Deny、clear、remove）所在的路徑，
# 和應用程式根目錄，可能變成擋：只看這些點。HTTP 方法看 GET、POST、規則裡寫到的，再加一個代表「其他方法」的 OTHER
# （例如只允許 GET、POST，其他方法一律擋）。回傳依據，沒有就是 $null
function Test-AppExposed($Ctx, $App) {
    $pts = New-Object System.Collections.Generic.List[string]
    $pts.Add($App.AppUrl)
    $methods = New-Object System.Collections.Generic.List[string]
    $methods.Add('GET'); $methods.Add('POST'); $methods.Add('OTHER')
    foreach ($lv in $Ctx.Levels) {
        if ($lv.Kind -eq 'auth') { continue }
        $denyish = $false
        foreach ($r in $lv.Rules) {
            foreach ($v in $r.Verbs) { if (-not $methods.Contains($v)) { $methods.Add($v) } }
            if ($r.Access -eq 'deny' -or $r.Op -in 'clear', 'remove') { $denyish = $true }
        }
        if (-not $denyish -or $pts.Contains($lv.Prefix) -or -not (Test-UrlUnder $lv.Prefix $App.AppUrl)) { continue }
        if ([object]::ReferenceEquals((Find-App $Ctx $lv.Prefix), $App)) { $pts.Add($lv.Prefix) }
    }
    foreach ($p in $pts) {
        foreach ($m in $methods) {
            $d = Get-AnonAccess $Ctx $p $App $m
            if ($d.Decision -eq 'deny') { return $d }
        }
    }
    return $null
}
# 給人看的判斷結果（02_Forms驗證.csv）。設定沒有讀完整時不說得太肯定
function Get-ExposureText($App) {
    $basis = '預設'
    if ($App.Basis -and $App.Basis.Level) { $basis = $App.Basis.Level.Where }
    if ($App.Exposed -and $App.Incomplete) { return ('符合前提（依據：{0}）；但設定沒有讀完整，實際可能不同（見 Notes）' -f $basis) }
    if ($App.Exposed) { return ('符合前提（依據：{0}）' -f $basis) }
    if ($App.Incomplete) { return '無法確認（設定沒有讀完整，見 Notes）' }
    if ($App.Forms) { return 'Forms 驗證，但設定檔沒有擋沒登入的人（只靠程式檢查登入的不在已知前提內）' }
    return '不是 Forms 驗證'
}
# 一個虛擬目錄的實體資料夾裡，由淺到深找 web.config。站台裡別的應用程式、虛擬目錄管的網址（Shadow）不進去，
# 連結資料夾不進去；深度、資料夾數（排進來的就算）、設定檔數有上限。沒找完整時 Incomplete 是 $true，原因加進 Notes
function Find-WebConfigs([string]$Root, [string]$RootUrl, [string[]]$Shadow, $Notes) {
    $found = New-Object System.Collections.Generic.List[object]
    $q = New-Object System.Collections.Generic.Queue[object]
    $q.Enqueue([pscustomobject]@{ Dir = $Root; Rel = ''; Depth = 0 })
    $queued = 1; $seen = 0; $denied = 0; $links = 0; $capped = $false; $deep = 0
    while ($q.Count -gt 0) {
        $c = $q.Dequeue()
        $seen++
        $cfg = Join-Path $c.Dir 'web.config'
        $cs = Get-PathState $cfg
        if ($cs -eq 'error') { $denied++ }
        elseif ($cs -ne 'absent') {
            if ($found.Count -ge $MaxSubCfg) { $capped = $true; break }
            $found.Add([pscustomobject]@{ Path = $cfg; Rel = $c.Rel })
        }
        try {
            foreach ($s in [System.IO.Directory]::EnumerateDirectories($c.Dir)) {
                if ($c.Depth -ge $MaxCfgDepth) { $deep++; break }
                try { if (([System.IO.File]::GetAttributes($s) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { $links++; continue } } catch { $denied++; continue }
                $name = [System.IO.Path]::GetFileName($s)
                $rel = $name
                if ($c.Rel) { $rel = $c.Rel + '/' + $name }
                $u = Join-Url $RootUrl $rel
                $own = $true
                foreach ($x in $Shadow) { if (Test-UrlUnder $u $x) { $own = $false; break } }
                if (-not $own) { continue }
                if ($queued -ge $MaxCfgDirs) { $capped = $true; break }
                $q.Enqueue([pscustomobject]@{ Dir = $s; Rel = $rel; Depth = $c.Depth + 1 }); $queued++
            }
        } catch { $denied++ }
    }
    if ($capped) { $Notes.Add(('{0}：資料夾或 web.config 太多，只看了 {1} 個資料夾、{2} 個 web.config' -f $Root, $seen, $found.Count)) }
    if ($deep -gt 0) { $Notes.Add(('{0}：超過 {1} 層的子資料夾沒有找' -f $Root, $MaxCfgDepth)) }
    if ($denied -gt 0) { $Notes.Add(('{0}：有 {1} 個資料夾讀不到' -f $Root, $denied)) }
    if ($links -gt 0) { $Notes.Add(('{0}：有 {1} 個連結資料夾（junction 之類）沒有進去，裡面的 web.config 沒有看' -f $Root, $links)) }
    return [pscustomobject]@{ Configs = $found; Incomplete = ($capped -or $deep -gt 0 -or $denied -gt 0 -or $links -gt 0) }
}
# 一個站台的判斷資料：應用程式、虛擬目錄的對應，所有設定檔的存取規則、驗證方式、預設文件，每個應用程式符不符合前提。
# Rows：這個站台在 02_IIS站台.csv 的列；AhcIis：applicationHost.config 伺服器層的 IIS URL 授權規則（讀不到是 $null）。
# 網站目錄在網路路徑上時，和其他檢查一樣照讀（見檔頭說明）；網站目錄裡的連結資料夾不進去
function New-SiteCtx([string]$SiteId, $Rows, $AhcIis) {
    $key = 'W3SVC' + $SiteId
    $site = [string]$Rows[0].Site
    $ctx = [pscustomobject]@{ SiteKey = $key; Site = $site; Levels = (New-Object System.Collections.Generic.List[object]); Apps = @(); Maps = @()
        HasServerIis = $false; Cache = @{}; DirCache = @{} }
    $maps = @(foreach ($r in $Rows) {
        [pscustomobject]@{ Url = (Join-Url $r.AppPath $r.VirtualDir); AppUrl = (Join-Url $r.AppPath ''); Physical = (Format-PhysPath $r.PhysicalPath)
            IsApp = ($r.VirtualDir -eq '/'); AllowSub = ([string]$r.AllowSubDirConfig -ne 'false') }
    })
    $ctx.Maps = @($maps | Sort-Object { $_.Url.Length } -Descending)
    $apps = @(foreach ($m in @($maps | Where-Object { $_.IsApp })) {
        [pscustomobject]@{ SiteKey = $key; SiteId = $SiteId; Site = $site; AppUrl = $m.AppUrl; AppPath = ('/' + $m.AppUrl); PhysicalPath = $m.Physical
            Mode = ''; LoginUrl = ''; LoginRel = $null; Forms = $false; Exposed = $false; Basis = $null; Incomplete = $false
            Notes = (New-Object System.Collections.Generic.List[string]); DefNode = $null; DefDoc = $null }
    })
    $ctx.Apps = @($apps | Sort-Object { $_.AppUrl.Length } -Descending)
    # 讀不到的設定：影響到的應用程式（網址在 Prefix 底下，或包含 Prefix）都標成不完整
    $markScope = {
        param([string]$Prefix, [string]$Why)
        foreach ($a in $apps) { if ((Test-UrlUnder $a.AppUrl $Prefix) -or (Test-UrlUnder $Prefix $a.AppUrl)) { $a.Incomplete = $true; $a.Notes.Add($Why) } }
    }
    # applicationHost.config：伺服器層，以及 <location> 指到這個站台的 IIS URL 授權
    if ($AhcIisFailed) { & $markScope '' 'applicationHost.config 伺服器層的 IIS URL 授權讀不到（見「資料範圍與缺口」）' }
    if ($AhcIis -and $AhcIis.Count -gt 0) {
        $ctx.HasServerIis = $true
        $ctx.Levels.Add([pscustomobject]@{ Kind = 'iis'; Prefix = ''; Seg = 0; Depth = -2; Order = 0; App = $null; NoInherit = $false; Time = $AhcIisTime; Rules = $AhcIis; Where = $AhcIisWhere })
    }
    if ($iis) {
        foreach ($loc in @($iis.SelectNodes('/configuration/location'))) {
            $lp = ([string]$loc.GetAttribute('path')).Replace('\', '/').Trim('/')
            $prefix = $null; $dep = -1
            if ($lp -eq '') { $prefix = ''; $dep = -2 }
            elseif ($lp -ieq $site) { $prefix = '' }
            elseif ($lp.StartsWith($site + '/', [StringComparison]::OrdinalIgnoreCase)) { $prefix = $lp.Substring($site.Length + 1).ToLowerInvariant() }
            if ($null -eq $prefix) { continue }
            $raw = $loc.SelectSingleNode("*[local-name()='system.webServer']/*[local-name()='security']/*[local-name()='authorization']")
            if (-not $raw) { continue }
            $before = $CfgProblems.Count
            $n = Resolve-CfgNode $raw $ahcPath
            $file = $script:LastCfgFile
            if ($CfgProblems.Count -gt $before) { & $markScope $prefix ('applicationHost.config <location {0}> 的 IIS URL 授權讀不到' -f $lp) }
            $where = 'applicationHost.config <location {0}>' -f $lp
            $t = $AhcTime
            if ($file) { $where += '（' + [System.IO.Path]::GetFileName($file) + '）'; try { $t = [System.IO.File]::GetLastWriteTime($file) } catch { } }
            $rules = Get-IisRules $n
            if ($rules.Count -gt 0) {
                $ctx.Levels.Add([pscustomobject]@{ Kind = 'iis'; Prefix = $prefix; Seg = (Get-SegCount $prefix); Depth = $dep; Order = 0; App = $null
                    NoInherit = ($loc.GetAttribute('inheritInChildApplications') -eq 'false'); Time = $t; Rules = $rules; Where = $where })
            }
        }
    }
    foreach ($m in $maps) {
        $app = $null
        foreach ($a in $apps) { if ($a.AppUrl -eq $m.AppUrl) { $app = $a; break } }
        if (-not $app -or -not $m.Physical) { continue }
        # 實體路徑：不存在就略過（網站資料夾已刪、設定還留著，打不開）；讀不到不能當成不存在
        $ps = Get-PathState $m.Physical
        if ($ps -eq 'absent') { continue }
        if ($ps -eq 'error' -or $ps -eq 'file') { $app.Incomplete = $true; $app.Notes.Add(('{0} 讀不到，裡面的 web.config 沒有看' -f $m.Physical)); continue }
        if ($m.AllowSub) {
            $shadow = @($maps | Where-Object { $_.Url -ne $m.Url -and (Test-UrlUnder $_.Url $m.Url) } | ForEach-Object { $_.Url })
            $fw = Find-WebConfigs $m.Physical $m.Url $shadow $app.Notes
            if ($fw.Incomplete) { $app.Incomplete = $true }
            $cfgs = $fw.Configs.ToArray()
        } else {
            # allowSubDirConfig="false"：IIS 只讀這個虛擬目錄根目錄的 web.config
            $rc = Join-Path $m.Physical 'web.config'
            $rs = Get-PathState $rc
            $cfgs = @()
            if ($rs -eq 'error') { $app.Incomplete = $true; $app.Notes.Add(('{0} 讀不到' -f $rc)) }
            elseif ($rs -ne 'absent') { $cfgs = @([pscustomobject]@{ Path = $rc; Rel = '' }) }
        }
        foreach ($cf in $cfgs) {
            $label = 'web.config'
            if ($cf.Rel) { $label = $cf.Rel.Replace('/', '\') + '\web.config' }
            if ($m.Url -ne $m.AppUrl) { $label = '（虛擬目錄 /' + $m.Url + '）' + $label }
            $before = $CfgProblems.Count
            $doc = $null; $time = $null
            try {
                $time = [System.IO.File]::GetLastWriteTime($cf.Path)
                $doc = Read-XmlSafe -Path $cf.Path
            } catch {
                $CfgProblems.Add(('{0}：讀不到或不是正確的 XML（{1}），存取規則沒有判斷（CVE-2026-105519）' -f $cf.Path, (Limit-Text $_.Exception.Message 80)))
            }
            $isRoot = ($m.IsApp -and -not $cf.Rel)
            if ($doc) {
                Add-CfgLevels $ctx $doc $cf.Path (Join-Url $m.Url $cf.Rel) $label $app $time $isRoot
                if ($isRoot) { $app.DefNode = Resolve-CfgNode ($doc.SelectSingleNode("/*/*[local-name()='system.webServer']/*[local-name()='defaultDocument']")) $cf.Path }
            }
            if ($CfgProblems.Count -gt $before) {
                $why = '{0} 沒有讀完整（見「資料範圍與缺口」）' -f $label
                if ($doc) { & $markScope (Join-Url $m.Url $cf.Rel) $why } else { $app.Incomplete = $true; $app.Notes.Add($why) }
            }
        }
    }
    # inheritInChildApplications="false"：設定只給目標路徑所屬的應用程式（不是寫設定的那個）
    foreach ($lv in $ctx.Levels) { if ($lv.NoInherit) { $lv.App = Find-App $ctx $lv.Prefix } }
    # 由上往下：上層應用程式的設定沒讀完整，子應用程式繼承到的也不確定；預設文件清單照上層再套自己的
    foreach ($a in @($apps | Sort-Object { $_.AppUrl.Length })) {
        $par = $null
        foreach ($p in $apps) {
            if (-not [object]::ReferenceEquals($a, $p) -and $p.AppUrl -ne $a.AppUrl -and (Test-UrlUnder $a.AppUrl $p.AppUrl)) {
                if (-not $par -or $p.AppUrl.Length -gt $par.AppUrl.Length) { $par = $p }
                if ($p.Incomplete) { $a.Incomplete = $true; $a.Notes.Add(('上層應用程式（{0}）的設定沒有讀完整' -f $p.AppPath)) }
            }
        }
        $from = $AhcDefDoc
        if ($par) { $from = $par.DefDoc }
        $a.DefDoc = New-DefDocState $from
        Update-DefDocs $a.DefDoc $a.DefNode
    }
    foreach ($a in $apps) {
        Resolve-AppAuth $ctx $a
        if ($a.Forms) {
            $b = Test-AppExposed $ctx $a
            if ($b) { $a.Exposed = $true; $a.Basis = $b }
        }
    }
    return $ctx
}

$FormsApps = New-Object System.Collections.Generic.List[object]
$SiteCtx = @{}        # 所有站台的判斷資料
$AnonSites = @{}      # 有符合前提應用程式的站台（IIS log 只看這些）
# log 的 s-sitename：預設是 W3SVC<編號>；也可能是站台名稱。兩種分開對照（站台名稱剛好長得像 W3SVC<編號> 時不會搞混）
$SiteIdMap = @{}; $SiteNameMap = @{}
$ahcIisRules = $null; $AhcTime = $null; $AhcIisTime = $null; $AhcIisFailed = $false
$AhcIisWhere = 'applicationHost.config（伺服器）'
$AhcDefDoc = New-DefDocState $null
if ($iis) {
    try { $AhcTime = [System.IO.File]::GetLastWriteTime($ahcPath) } catch { }
    $AhcIisTime = $AhcTime
    $xpAuth = '/configuration/system.webServer/security/authorization'
    $rawAuth = $iis.SelectSingleNode($xpAuth)
    $n = Get-AhcSection $xpAuth
    if ($n) { $ahcIisRules = Get-IisRules $n }
    elseif ($rawAuth -and $rawAuth.GetAttribute('configSource')) { $AhcIisFailed = $true }
    $src = $script:AhcSource[$xpAuth]
    if ($src) {
        $AhcIisWhere = 'applicationHost.config（伺服器，{0}）' -f [System.IO.Path]::GetFileName($src)
        try { $AhcIisTime = [System.IO.File]::GetLastWriteTime($src) } catch { }
    }
    Update-DefDocs $AhcDefDoc (Get-AhcSection '/configuration/system.webServer/defaultDocument')
}
foreach ($sid in @($siteRows | ForEach-Object { $_.SiteId } | Select-Object -Unique)) {
    $ctx = New-SiteCtx $sid @($siteRows | Where-Object { $_.SiteId -eq $sid }) $ahcIisRules
    $SiteCtx[$ctx.SiteKey] = $ctx
    $SiteIdMap[$ctx.SiteKey.ToLowerInvariant()] = $ctx.SiteKey
    if ($ctx.Site) {
        # 同名的站台：分不出是哪一個，對不到
        $nk = $ctx.Site.ToLowerInvariant()
        if ($SiteNameMap.ContainsKey($nk)) { $SiteNameMap[$nk] = '' } else { $SiteNameMap[$nk] = $ctx.SiteKey }
    }
    foreach ($a in $ctx.Apps) { $FormsApps.Add($a) }
    if (@($ctx.Apps | Where-Object { $_.Exposed }).Count -gt 0) { $AnonSites[$ctx.SiteKey] = $ctx }
}
$decText = @{ deny = '擋沒登入的人'; allow = '允許沒登入的人' }
$formsRows = @(foreach ($a in ($FormsApps | Sort-Object SiteKey, AppUrl)) {
    $ctx = $SiteCtx[$a.SiteKey]
    # 這個應用程式用得到的規則：應用程式裡的，以及上層管到它的
    $lvs = @($ctx.Levels | Where-Object { $_.Kind -ne 'auth' -and (Test-LevelFor $_ $a) -and (
            ((Test-UrlUnder $_.Prefix $a.AppUrl) -and [object]::ReferenceEquals((Find-App $ctx $_.Prefix), $a)) -or
            ($_.Prefix -ne $a.AppUrl -and (Test-UrlUnder $a.AppUrl $_.Prefix))) } | Sort-Object Seg, Depth, Order)
    if (-not $a.Forms -and $lvs.Count -eq 0 -and -not $a.Incomplete) { continue }
    $root = Get-AnonAccess $ctx $a.AppUrl $a 'GET'
    $rootText = '允許沒登入的人（沒有設定）'
    if ($root.Level) { $rootText = '{0}（{1}）' -f $decText[$root.Decision], $root.Level.Where }
    elseif ($root.Decision -eq 'deny') { $rootText = $decText['deny'] }
    $forms = '否'
    if ($a.Forms) { $forms = '是' } elseif ($a.Incomplete) { $forms = '無法確認' }
    [pscustomobject]@{
        Site = $a.Site; SiteId = $a.SiteId; AppPath = $a.AppPath; PhysicalPath = $a.PhysicalPath; FormsAuth = $forms
        LoginUrl = (Format-Cell $a.LoginUrl 200 -Secret); RootAnonymous = $rootText
        Rules = (Limit-Text ((@($lvs | ForEach-Object { '{0}：{1}' -f $_.Where, (Format-Rules $_.Rules) })) -join '；') 2000)
        'CVE-2026-105519' = (Get-ExposureText $a); Notes = (Limit-Text (@($a.Notes) -join '；') 1000)
    }
})
[void](Export-Rows $formsRows '02_Forms驗證.csv')
$ExposedApps = @($FormsApps | Where-Object { $_.Exposed })
$UnsureApps = @($FormsApps | Where-Object { -not $_.Exposed -and $_.Incomplete })

Add-ProblemList $CfgProblems 'web.config'
[void](Export-Rows $cfgRows '02_web.config.csv')


# =====================================================================
Write-Section '3. IIS log（W3C）'
# =====================================================================
foreach ($d in $ExtraW3CLogDir) { if ($d -and -not $W3CLogDirs.Contains($d)) { $W3CLogDirs.Add($d) } }

$sp = '(\+|%20| )'
# 陣列裡的字串相加要加括號：逗號比 + 先算，不加會拆成兩個元素（單獨的 sub、new 會讓幾乎每一行都進細查）
$preParts = @(
    "[$QuoteChars$SepChars]", '%e2%80%(9[cd]|a[89])', '%ef%bc%82', '%u(201[cd]|ff02|202[89])',
    'winsxs', 'aspnet_webadmin', '/\.{3,}', '/\.\.(\+|%20)+/', '\\\.\.', '/\([a-z]\(', 'o_[a-z0-9]{6}\.txt', 'nmx_', 'kb\d+\.tmp',
    'zz_probe', 'nemesiis', "end$sp(sub|with|class|function)", ("shared$sp" + 'sub'), ("sub$sp" + 'new'), 'httpcontext\.current',
    'writeall(bytes|text|lines)', 'frombase64string', 'processstartinfo', 'process\.start', 'assembly\.load'
) + @($IocIps | ForEach-Object { [regex]::Escape($_) }) + @($IocIpPrefixes | ForEach-Object { [regex]::Escape($_) })
$RxPre = [regex]::new(($preParts -join '|'), 'IgnoreCase, Compiled')

$UriRules = @(
    @{ Id = 'Q'; Level = '紅'; Text = 'Unicode 引號'; On = 'uri'; Rx = [regex]::new("[$QuoteChars]") },
    @{ Id = 'S'; Level = '紅'; Text = 'Unicode 換行字元'; On = 'uri'; Rx = [regex]::new("[$SepChars]") },
    @{ Id = 'Q'; Level = '紅'; Text = '編碼的 Unicode 引號'; On = 'uri'; Rx = [regex]::new('%e2%80%9[cd]|%ef%bc%82|%u201[cd]|%uff02', 'IgnoreCase') },
    @{ Id = 'S'; Level = '紅'; Text = '編碼的 Unicode 換行'; On = 'uri'; Rx = [regex]::new('%e2%80%a[89]|%u202[89]', 'IgnoreCase') },
    @{ Id = 'C'; Level = '紅'; Text = 'VB 程式碼片段'; On = 'uri'; Rx = [regex]::new("end$sp(sub|with|class|function)\b|shared$sp" + "sub|sub$sp" + 'new\b|httpcontext\.current', 'IgnoreCase') },
    # 塞進去的程式常用的寫法：寫檔（File.WriteAllBytes）、解 Base64、啟動程式、載入組件（網址裡正常不會有）
    @{ Id = 'C'; Level = '紅'; Text = '程式碼字樣（寫檔、解 Base64、啟動程式）'; On = 'uri'; Rx = [regex]::new("writeall(bytes|text|lines)|frombase64string|processstartinfo|process\.start$sp*(\(|%28)|assembly\.load$sp*(\(|%28)", 'IgnoreCase') },
    @{ Id = 'C'; Level = '紅'; Text = '指向 WinSxS（攻擊目標）'; On = 'uri'; Rx = [regex]::new('winsxs|aspnet_webadmin', 'IgnoreCase') },
    # 攻擊工具的標記（NEMESIIS-RCE: 這類）；只有 nemesiis 一個字不算（公告、說明頁的網址也會有）
    @{ Id = 'C'; Level = '紅'; Text = '攻擊工具標記 NEMESIIS'; On = 'uri'; Rx = [regex]::new('nemesiis-(rce|cmd|end)|__nemesiis', 'IgnoreCase') },
    @{ Id = 'O'; Level = '紅'; Text = '讀回攻擊輸出檔'; On = 'stem'; Rx = [regex]::new('/(o_[a-z0-9]{6}\.txt|nmx_[^/]*\.txt|zz_probe\.txt|kb\d+\.tmp)$', 'IgnoreCase') },
    @{ Id = 'D'; Level = '黃'; Text = '三點以上的路徑段 /.../'; On = 'stem'; Rx = [regex]::new('(^|/)\.{3,}(/|$)') },
    @{ Level = '黃'; Text = '空白偽裝的上層路徑 /..+/'; On = 'stem'; Rx = [regex]::new('/\.\.(\+|%20)+/') },
    @{ Level = '黃'; Text = '反斜線上層路徑 \..'; On = 'uri'; Rx = [regex]::new('\\\.\.') },
    @{ Level = '黃'; Text = 'cookieless 標記 /(X(…))/'; On = 'stem'; Rx = [regex]::new('/\((?:[a-z]\([^)]*\))+\)', 'IgnoreCase') },
    @{ Level = '黃'; Text = '路徑裡有 ?（可能是被替換的 Unicode）'; On = 'stem'; Rx = [regex]::new('\?') }
)

# 公開的攻擊把引號、換行字元、VB 程式碼一起放在路徑裡。
# - 路徑裡只有 Unicode 引號、沒有換行字元、程式碼片段或 /.../：中文網址偶爾會有，算黃
# - 只出現在查詢字串的（例如中文搜尋打了彎引號）算黃；查詢字串裡引號、換行字元、程式碼片段都有（完整的攻擊形狀）才算紅
function Test-UriRules([string]$Stem, [string]$Query) {
    $hits = @(); $stemRed = @(); $queryRed = @(); $yellow = $false; $triple = $false
    foreach ($r in $UriRules) {
        $inStem = $r.Rx.IsMatch($Stem)
        $inQuery = [bool]($r.On -eq 'uri' -and $Query -and $r.Rx.IsMatch($Query))
        if (-not ($inStem -or $inQuery)) { continue }
        if ($r.Level -eq '紅') {
            # 路徑、查詢字串分開記：同一條規則兩邊都有時，查詢字串那邊也要算
            if ($inStem) { $hits += $r.Text; $stemRed += $r.Id }
            if ($inQuery) {
                $queryRed += $r.Id; $yellow = $true
                if (-not $inStem) { $hits += ($r.Text + '（在查詢字串）') }
            }
        } else {
            $hits += $r.Text; $yellow = $true
            if ($r.Id -eq 'D') { $triple = $true }
        }
    }
    $lvl = ''
    if ($stemRed.Count -gt 0) {
        if (@($stemRed | Where-Object { $_ -ne 'Q' }).Count -gt 0 -or $triple) { $lvl = '紅' }
        else { $lvl = '黃'; $hits += '（路徑只有 Unicode 引號，沒有換行字元或程式碼片段）' }
    } elseif ($yellow) { $lvl = '黃' }
    if ($lvl -ne '紅' -and $queryRed -contains 'Q' -and $queryRed -contains 'S' -and $queryRed -contains 'C') {
        $hits += '查詢字串有完整的攻擊形狀'; $lvl = '紅'
    }
    if ($Stem.Length -ge 250) {
        $hits += ('超長路徑（{0} 字）' -f $Stem.Length)
        if (-not $lvl) { $lvl = '黃' }
    }
    return [pscustomobject]@{ Level = $lvl; Hits = $hits }
}

function Get-Field($Parts, $Idx, [string]$Name) {
    if ($Idx.ContainsKey($Name)) {
        $i = $Idx[$Name]
        if ($i -lt $Parts.Length) { return $Parts[$i] }
    }
    return ''
}

# 依來源 IP 統計：每一筆命中都算，不受明細上限影響
function Update-IpStat([hashtable]$Stats, [string]$Ip, [string]$Level, [string]$Stamp, [string]$Status) {
    if (-not $Ip) { $Ip = '-' }
    $s = $Stats[$Ip]
    if ($null -eq $s) {
        $s = [pscustomobject]@{ Red = 0; Yellow = 0; First = $Stamp; Last = $Stamp; Statuses = (New-Object 'System.Collections.Generic.HashSet[string]') }
        $Stats[$Ip] = $s
    }
    if ($Level -eq '紅') { $s.Red++ } else { $s.Yellow++ }
    if ($Stamp -and $Stamp -lt $s.First) { $s.First = $Stamp }
    if ($Stamp -and $Stamp -gt $s.Last) { $s.Last = $Stamp }
    if ($Status) { [void]$s.Statuses.Add($Status) }
}
function Get-TopIps([hashtable]$Stats, [string]$Prop) {
    return (@($Stats.GetEnumerator() | Where-Object { $_.Value.$Prop -gt 0 } | Sort-Object { $_.Value.$Prop } -Descending |
        Select-Object -First 3 | ForEach-Object { '{0}（{1} 筆）' -f $_.Key, $_.Value.$Prop }) -join '、')
}
$W3CHits = New-Object System.Collections.Generic.List[object]
$MaxHits = 50000       # 黃色最多留幾筆明細
$MaxRedHits = 20000    # 紅色最多留幾筆明細（筆數、統計不受上限影響）
$script:HitOverflow = 0
$script:W3CRed = 0; $script:W3CYellow = 0; $script:W3CRedKept = 0; $script:W3CYellowKept = 0
$script:W3CStats = @{}; $script:W3CFirstRed = ''; $script:W3COkRead = 0
$script:W3CRedIps = New-Object 'System.Collections.Generic.HashSet[string]'
$W3CProblems = New-Object System.Collections.Generic.List[string]
# log 的時間是 UTC：檢查起點換成 UTC 的「日期 時間」來比（只比日期會多收前一天的紀錄）
$sinceUtcStamp = $Since.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
# 這筆紀錄是不是在檢查起點之前；沒有 time 欄位就只比日期（起點那天的都收），沒有 date 欄位就收
function Test-BeforeSince([string]$Date, [string]$Time) {
    if (-not $Date) { return $false }
    if ($Time) { return (('{0} {1}' -f $Date, $Time) -lt $sinceUtcStamp) }
    return ($Date -lt $sinceUtcStamp.Substring(0, 10))
}
# logInUTF8=false 時，IIS 用系統碼頁（繁中是 950）記 log：照碼頁讀，用 UTF-8 讀會把彎引號讀壞而漏掉
$W3CEncoding = [System.Text.Encoding]::UTF8
if (-not $logInUtf8) { $W3CEncoding = [System.Text.Encoding]::Default }

# CVE-2026-105519：沒登入卻打開了要登入的頁面（回應 200）。只看有符合前提應用程式的站台，每個應用程式分開統計；
# 整個期間都沒有記到登入帳號的應用程式不列（IIS 記不到 Forms 的帳號時，看起來都像沒登入），掃完才決定
$MaxAnonPerApp = 1000; $MaxAnonHits = 5000
$AnonStat = @{}
$script:AnonUnmapped = 0; $script:AnonTruncated = 0; $script:AnonMethodUnsure = 0
$DynExtRx = [regex]::new('\.(aspx|ashx|asmx|svc|cshtml|vbhtml|xamlx|rem|soap)(/|$)', 'IgnoreCase')
$StaticTailRx = [regex]::new('\.[a-z0-9]{1,8}$', 'IgnoreCase')
# 路徑的等價寫法（Microsoft 沒公布攻擊用哪一種；這些是資安廠商列的找法）：換成一般寫法來比對，並記下用了哪些。
# IIS log 記的是解碼後的路徑，空白記成 +：比對前換回空白（路徑裡本來就有 + 的，會被當成空白）
function Get-NormStem([string]$Stem) {
    $marks = New-Object System.Collections.Generic.List[string]
    $s = ([string]$Stem).Replace('+', ' ')
    if ($s.Contains('\')) { $marks.Add('反斜線'); $s = $s.Replace('\', '/') }
    if ($s -match '(?i)::\$data') { $marks.Add('::$DATA'); $s = [regex]::Replace($s, '(?i)::\$data', '') }
    if ($s.Contains('//')) { $marks.Add('連續斜線'); $s = [regex]::Replace($s, '/{2,}', '/') }
    if ($s.Contains('%')) { $marks.Add('解碼後還有 %（重複編碼）') }
    if ($s.Contains(';')) { $marks.Add('分號') }
    $segs = $s.Split('/')
    $trail = $false; $short = $false
    for ($i = 0; $i -lt $segs.Length; $i++) {
        # 每一段結尾的點、空白：Windows 開檔時會忽略
        $t = $segs[$i].TrimEnd('.', ' ')
        if ($t -ne $segs[$i]) { $trail = $true; $segs[$i] = $t }
        if ($segs[$i] -match '~\d') { $short = $true }
    }
    if ($trail) { $marks.Add('結尾的點或空白') }
    if ($short) { $marks.Add('8.3 短檔名（~1）') }
    $p = ($segs -join '/').ToLowerInvariant()
    return [pscustomobject]@{ Path = $p.Trim('/'); IsDir = ($p.EndsWith('/') -or $p -eq ''); Marks = @($marks) }
}
# 目錄請求實際由哪個預設文件回應（照應用程式的預設文件清單，看磁碟上有沒有這個檔）：回傳 Dynamic（是不是 .aspx）與 Url
# （判斷存取規則、登入頁用的網址：IIS 會把請求轉給那個預設文件）。預設文件停用、找不到、
# 或路徑上有連結（網站目錄裡的連結不跟著走）：當作動態，用目錄本身判斷
function Get-DirTarget($Ctx, [string]$Url) {
    if ($Ctx.DirCache.ContainsKey($Url)) { return $Ctx.DirCache[$Url] }
    $res = [pscustomobject]@{ Dynamic = $true; Url = $Url }
    $app = Find-App $Ctx $Url
    $files = $IisDefaultDocs; $enabled = $true
    if ($app -and $app.DefDoc) { $files = $app.DefDoc.Files.ToArray(); $enabled = $app.DefDoc.Enabled }
    $m = $null
    foreach ($x in $Ctx.Maps) { if (Test-UrlUnder $Url $x.Url) { $m = $x; break } }
    if ($enabled -and $m -and $m.Physical) {
        $dir = $m.Physical; $ok = $true
        if ($Url.Length -gt $m.Url.Length) {
            foreach ($part in $Url.Substring($m.Url.Length).Trim('/').Split('/')) {
                $dir = Join-Path $dir $part
                if ((Get-PathState $dir) -ne 'dir') { $ok = $false; break }
            }
        }
        if ($ok) {
            foreach ($d in $files) {
                $s = Get-PathState (Join-Path $dir $d)
                if ($s -eq 'error') { break }
                if ($s -ne 'absent') { $res = [pscustomobject]@{ Dynamic = ($d -like '*.aspx'); Url = (Join-Url $Url $d) }; break }
            }
        }
    }
    if ($Ctx.DirCache.Count -lt 5000) { $Ctx.DirCache[$Url] = $res }
    return $res
}
# 會進 ASP.NET、受 web.config 的 authorization 管的請求（目錄請求另外看預設文件）：路徑裡有動態頁面
# （後面可以接 /…，例如 a.aspx/x.css 執行的是 a.aspx）、沒有副檔名的路由。.axd、靜態檔不算；帶點的路由（例如 /releases/1.2）看不出來
function Test-DynamicPath([string]$Url) {
    if ($DynExtRx.IsMatch($Url)) { return $true }
    $last = $Url.Substring($Url.LastIndexOf('/') + 1)
    return ($last -notmatch '\.')
}
# 沒登入卻拿到 200 的這個請求，是不是「要登入的頁面」：不是就回傳 $null，是就回傳判斷的細節（含依據的設定）
function Get-AnonVerdict($Ctx, [string]$Stem, [string]$Method) {
    $n = Get-NormStem $Stem
    $url = $n.Path
    $app = Find-App $Ctx $url
    if (-not $app -or -not $app.Forms) { return $null }
    $target = $url
    if ($n.IsDir) {
        $t = Get-DirTarget $Ctx $url
        if (-not $t.Dynamic) { return $null }
        $target = $t.Url
    } elseif (-not (Test-DynamicPath $url)) { return $null }
    # 登入頁：實際回應的頁面，或請求的路徑本身（例如登入頁設成 ~/）
    $rel = $target; $relReq = $url
    if ($app.AppUrl) {
        $rel = $target.Substring([Math]::Min($target.Length, $app.AppUrl.Length)).Trim('/')
        $relReq = $url.Substring([Math]::Min($url.Length, $app.AppUrl.Length)).Trim('/')
    }
    if ($null -ne $app.LoginRel -and ($rel -eq $app.LoginRel -or $relReq -eq $app.LoginRel)) { return $null }
    $d = Get-AnonAccess $Ctx $target $app $Method
    if ($d.Decision -ne 'deny') { return $null }
    return [pscustomobject]@{ App = $app; Url = $target; Marks = $n.Marks; Level = $d.Level }
}
function Get-AnonStat($App) {
    $k = $App.SiteKey + '|' + $App.AppUrl
    $s = $AnonStat[$k]
    if ($null -eq $s) {
        $s = [pscustomobject]@{ App = $App; Ok200 = 0; WithUser = 0; Hits = 0; Marked = 0; Ips = @{}; Rows = (New-Object System.Collections.Generic.List[object]); Dropped = 0 }
        $AnonStat[$k] = $s
    }
    return $s
}
function Test-AnonLine([string]$Line, $Idx, [string]$DirSite, [string]$File, [int]$LineNo) {
    $p = $Line.Split(' ')
    if ((Get-Field $p $Idx 'sc-status') -ne '200') { return }
    # 欄位比標頭少（例如正在寫的最後一行）：缺的欄位會被當成空的，帳號看起來像沒登入，不算
    if ($p.Length -lt $Idx.Count) { $script:AnonTruncated++; return }
    $d = Get-Field $p $Idx 'date'; $tm = Get-Field $p $Idx 'time'
    if (Test-BeforeSince $d $tm) { return }
    $site = $DirSite
    if (-not $site) {
        # 集中記錄：s-sitename 是 W3SVC<編號>（預設），或站台名稱（空白可能記成 +）
        $sn = (Get-Field $p $Idx 's-sitename').ToLowerInvariant()
        if ($sn -match '^w3svc\d+$') { $site = $SiteIdMap[$sn] }
        else {
            $site = $SiteNameMap[$sn]
            if (-not $site) { $site = $SiteNameMap[$sn.Replace('+', ' ')] }
        }
        if (-not $site) { $script:AnonUnmapped++; return }
    }
    $ctx = $AnonSites[$site]
    if (-not $ctx) { return }
    $stem = Get-Field $p $Idx 'cs-uri-stem'
    $low = $stem.ToLowerInvariant()
    # 有沒有等價寫法的特徵；找應用程式時，有特徵的先換成一般寫法（帳號的統計與命中用同一個應用程式）
    $clean = ($low.IndexOfAny([char[]]':~\;%') -lt 0 -and $low.IndexOf('//') -lt 0 -and $low -notmatch '[. +](/|$)')
    if ($clean) { $canon = $low.Replace('+', ' ').Trim('/') } else { $canon = (Get-NormStem $stem).Path }
    $app = Find-App $ctx $canon
    if (-not $app -or -not $app.Exposed) { return }
    $st = Get-AnonStat $app
    $st.Ok200++
    $user = Get-Field $p $Idx 'cs-username'
    if ($user -and $user -ne '-') { $st.WithUser++; return }
    # 明顯是靜態檔、又沒有等價寫法的特徵：不必細算
    if ($clean -and -not $DynExtRx.IsMatch($low) -and $StaticTailRx.IsMatch($low)) { return }
    # 沒有 cs-method：GET、POST、其他方法的結果都一樣才判斷；不一樣的不列，寫進缺口
    $method = (Get-Field $p $Idx 'cs-method').ToUpperInvariant()
    $tryMethods = @($method)
    if (-not $method) { $tryMethods = @('GET', 'POST', 'OTHER') }
    $v = $null; $miss = $false
    foreach ($mm in $tryMethods) {
        $ck = $mm + ' ' + $low
        $vv = $ctx.Cache[$ck]
        if ($null -eq $vv) {
            $vv = Get-AnonVerdict $ctx $stem $mm
            if ($null -eq $vv) { $vv = $false }
            if ($ctx.Cache.Count -ge 20000) { $ctx.Cache.Clear() }
            $ctx.Cache[$ck] = $vv
        }
        if ($vv -is [bool]) { $miss = $true } elseif (-not $v) { $v = $vv }
    }
    if (-not $v) { return }
    if ($miss) { $script:AnonMethodUnsure++; return }
    $st.Hits++
    if ($v.Marks.Count -gt 0) { $st.Marked++ }
    $cip = Get-Field $p $Idx 'c-ip'
    Update-IpStat $st.Ips $cip '黃' (('{0} {1}' -f $d, $tm).Trim()) '200'
    if ($st.Rows.Count -ge $MaxAnonPerApp) { $st.Dropped++; return }
    $query = Get-Field $p $Idx 'cs-uri-query'
    if ($query -eq '-') { $query = '' }
    $xff = ''
    foreach ($k in @($Idx.Keys)) { if ($k -match 'x-forwarded-for') { $xff = Get-Field $p $Idx $k; break } }
    $rule = '沒登入卻打開了要登入的頁面（200，CVE-2026-105519 的可能跡象）'
    if ($v.Marks.Count -gt 0) { $rule += '；路徑有等價寫法：' + ($v.Marks -join '、') }
    if ($v.Url -ne $canon) { $rule += '；實際回應的頁面：/' + $v.Url }
    if ($v.Level) {
        $basis = $v.Level.Where
        if ($v.Level.Time) { $basis += '，' + (Format-Time $v.Level.Time) + ' 修改' }
        $rule += '；依據（執行當下的設定）：' + $basis
    }
    # 欄位和其他命中一樣（同一個 CSV）
    $st.Rows.Add([pscustomobject]@{
        Level = '黃'; Rules = $rule
        date = $d; time = $tm; 's-sitename' = (Get-Field $p $Idx 's-sitename')
        'c-ip' = $cip; 'x-forwarded-for' = (Format-Cell $xff 200); 'cs-method' = (Format-Cell (Get-Field $p $Idx 'cs-method') 20)
        'cs-uri-stem' = (Format-Cell $stem 1000 -Secret); 'cs-uri-query' = (Format-Cell $query 400 -Secret); StemLength = $stem.Length
        'sc-status' = '200'; 'sc-substatus' = (Get-Field $p $Idx 'sc-substatus'); 'sc-bytes' = (Get-Field $p $Idx 'sc-bytes')
        'cs(User-Agent)' = (Format-Cell (Get-Field $p $Idx 'cs(User-Agent)') 200 -Secret)
        LogFile = $File; Line = $LineNo
    })
}

function Invoke-W3CScan([string]$Dir) {
    if (-not (Test-Path -LiteralPath $Dir)) { Add-Coverage "IIS log：資料夾不存在 $Dir"; return }
    # 這個資料夾是哪個站台的 log（W3SVC<編號>）；集中記錄、另外指定的資料夾用每一行的 s-sitename
    $dirSite = ''
    $leaf = Split-Path $Dir -Leaf
    if ($leaf -match '^W3SVC\d+$') { $dirSite = $leaf.ToUpperInvariant() }
    $enumErr = $null
    $all = @(Get-ChildItem -LiteralPath $Dir -Filter '*.log' -File -ErrorAction SilentlyContinue -ErrorVariable enumErr)
    foreach ($er in @($enumErr)) { if ($er) { $W3CProblems.Add(('{0}：列不出檔案（{1}）' -f $Dir, (Limit-Text $er.Exception.Message 80))) } }
    # 正在寫的檔，資料夾清單上的「最後寫入時間」可能還沒更新：最新建立的那個檔一律讀
    $newest = $all | Sort-Object CreationTime | Select-Object -Last 1
    $files = @($all | Where-Object { $_.LastWriteTime -ge $Since.Date -or $_ -eq $newest } | Sort-Object Name)
    if ($files.Count -eq 0) { Add-Coverage ("IIS log：{0} 沒有 {1} 之後的檔案" -f $Dir, $Since.ToString('yyyy-MM-dd', $Inv)); return }
    $lines = 0; $firstDate = ''; $lastDate = ''
    foreach ($f in $files) {
        Write-Host ('   ' + $f.FullName)
        $idx = @{}; $xffName = ''; $stemIdx = -1; $dateIdx = -1; $sr = $null; $lastLine = ''; $lastIdx = @{}; $fileLastDate = ''
        $noHeader = 0; $noStem = $false; $noTime = $false; $noDate = $false; $anonOn = $false; $noUserField = $false; $noSiteField = $false; $noMethodField = $false
        try {
            $fs = Open-SharedStream $f.FullName
            $sr = New-Object System.IO.StreamReader($fs, $W3CEncoding, $true)
            $ln = 0
            while ($null -ne ($line = $sr.ReadLine())) {
                $ln++
                if ($line.Length -eq 0) { continue }
                if ($line[0] -eq '#') {
                    if ($line.StartsWith('#Fields:')) {
                        $idx = @{}; $xffName = ''; $stemIdx = -1; $dateIdx = -1
                        $names = $line.Substring(8).Trim().Split(' ')
                        for ($i = 0; $i -lt $names.Length; $i++) {
                            $idx[$names[$i]] = $i
                            if ($names[$i] -match 'x-forwarded-for') { $xffName = $names[$i] }
                            if ($names[$i] -eq 'cs-uri-stem') { $stemIdx = $i }
                            if ($names[$i] -eq 'date') { $dateIdx = $i }
                        }
                        # 每一段欄位標頭都要看（同一個檔裡設定可能改過）
                        if ($stemIdx -lt 0) { $noStem = $true }
                        if (-not $idx.ContainsKey('time')) { $noTime = $true }
                        if ($dateIdx -lt 0) { $noDate = $true }
                        # CVE-2026-105519：這個站台（集中記錄時看 s-sitename）有符合前提的應用程式才檢查；沒有 sc-status、cs-username 就無法檢查
                        $anonOn = ($AnonSites.Count -gt 0 -and $stemIdx -ge 0 -and
                            (($dirSite -and $AnonSites.ContainsKey($dirSite)) -or (-not $dirSite -and $idx.ContainsKey('s-sitename'))))
                        if ($anonOn -and -not ($idx.ContainsKey('cs-username') -and $idx.ContainsKey('sc-status'))) { $anonOn = $false; $noUserField = $true }
                        if ($AnonSites.Count -gt 0 -and -not $dirSite -and -not $idx.ContainsKey('s-sitename')) { $noSiteField = $true }
                        if ($anonOn -and -not $idx.ContainsKey('cs-method')) { $noMethodField = $true }
                    }
                    continue
                }
                $lines++
                # 沒有欄位標頭（不是 W3C 格式或檔案不完整）：不知道哪一欄是網址，無法判讀
                if ($idx.Count -eq 0) { $noHeader++; continue }
                # 日期範圍從 date 欄位取（預設是第一欄；不是第一欄時才拆欄位）
                $dv = ''
                if ($dateIdx -eq 0) { if ($line.Length -ge 10) { $dv = $line.Substring(0, 10) } }
                elseif ($dateIdx -gt 0) { $dp = $line.Split(' '); if ($dateIdx -lt $dp.Length) { $dv = $dp[$dateIdx] } }
                if ($dv) { if (-not $firstDate) { $firstDate = $dv }; $fileLastDate = $dv }
                $lastLine = $line; $lastIdx = $idx
                # CVE-2026-105519：回應 200 的才細查（先用字串便宜地篩）
                if ($anonOn -and ($line.StartsWith('200 ') -or $line.IndexOf(' 200') -ge 0)) { Test-AnonLine $line $idx $dirSite $f.FullName $ln }
                # 先用便宜的條件篩：整行符合預先過濾，或路徑很長、路徑裡有 ?，才細查
                # （整行很短、哪裡都沒有 ?、也不符合預先過濾的，不必拆欄位）
                if ($line.Length -lt 250 -and $line.IndexOf('?') -lt 0 -and -not $RxPre.IsMatch($line)) { continue }
                $p = $line.Split(' ')
                $stemQuick = ''
                if ($stemIdx -ge 0 -and $stemIdx -lt $p.Length) { $stemQuick = $p[$stemIdx] }
                if ($stemQuick.Length -lt 250 -and $stemQuick.IndexOf('?') -lt 0 -and -not $RxPre.IsMatch($line)) { continue }
                $d = Get-Field $p $idx 'date'; $tm = Get-Field $p $idx 'time'
                $stamp = ('{0} {1}' -f $d, $tm).Trim()
                if (Test-BeforeSince $d $tm) { continue }
                $stem = Get-Field $p $idx 'cs-uri-stem'
                $query = Get-Field $p $idx 'cs-uri-query'
                if ($query -eq '-') { $query = '' }
                $res = Test-UriRules $stem $query
                $cip = Get-Field $p $idx 'c-ip'
                $xff = ''
                if ($xffName) { $xff = Get-Field $p $idx $xffName }
                # X-Forwarded-For 可能有好幾個 IP（經過多台代理）：逐一比對
                $xffIoc = $false
                if ($xff -and $xff -ne '-') {
                    foreach ($a in ($xff -split '[,+\s]+')) { if ($a -and (Test-IocIp ($a -replace ':\d+$', ''))) { $xffIoc = $true; break } }
                }
                if (Test-IocIp $cip) { $res.Hits += '來源是已知攻擊 IP'; $res.Level = '紅' }
                elseif ($xffIoc) { $res.Hits += 'X-Forwarded-For 裡有已知攻擊 IP'; $res.Level = '紅' }
                if (-not $res.Level) { continue }
                $status = Get-Field $p $idx 'sc-status'
                Update-IpStat $script:W3CStats $cip $res.Level $stamp $status
                # 計數、統計和明細分開：明細有上限，紅色不會因為黃色太多而被丟掉
                if ($res.Level -eq '紅') {
                    $script:W3CRed++
                    if (-not $script:W3CFirstRed -or $stamp -lt $script:W3CFirstRed) { $script:W3CFirstRed = $stamp }
                    [void]$script:W3CRedIps.Add($cip)
                    if ($status -eq '200' -and $res.Hits -contains '讀回攻擊輸出檔') { $script:W3COkRead++ }
                    if ($script:W3CRedKept -ge $MaxRedHits) { $script:HitOverflow++; continue }
                    $script:W3CRedKept++
                } else {
                    $script:W3CYellow++
                    if ($script:W3CYellowKept -ge $MaxHits) { $script:HitOverflow++; continue }
                    $script:W3CYellowKept++
                }
                $W3CHits.Add([pscustomobject]@{
                    Level = $res.Level; Rules = ($res.Hits -join '、')
                    date = $d; time = $tm; 's-sitename' = (Get-Field $p $idx 's-sitename')
                    'c-ip' = $cip; 'x-forwarded-for' = (Format-Cell $xff 200); 'cs-method' = (Format-Cell (Get-Field $p $idx 'cs-method') 20)
                    'cs-uri-stem' = (Format-Cell $stem 1000 -Secret); 'cs-uri-query' = (Format-Cell $query 400 -Secret); StemLength = $stem.Length
                    'sc-status' = $status; 'sc-substatus' = (Get-Field $p $idx 'sc-substatus'); 'sc-bytes' = (Get-Field $p $idx 'sc-bytes')
                    'cs(User-Agent)' = (Format-Cell (Get-Field $p $idx 'cs(User-Agent)') 200 -Secret)
                    LogFile = $f.FullName; Line = $ln
                })
            }
        } catch {
            $W3CProblems.Add(('{0}：讀取失敗（{1}）' -f $f.FullName, (Limit-Text $_.Exception.Message 100)))
        } finally { if ($sr) { $sr.Dispose() } }
        if ($noHeader -gt 0) { $W3CProblems.Add(('{0}：{1:N0} 行沒有欄位標頭（#Fields），不是 W3C 格式或檔案不完整，沒有檢查' -f $f.FullName, $noHeader)) }
        if ($noStem) { $W3CProblems.Add(('{0}：有一段欄位標頭沒有 cs-uri-stem，那段的網址規則沒有檢查' -f $f.FullName)) }
        if ($noTime) { $W3CProblems.Add(('{0}：有一段欄位標頭沒有 time，那段只用日期比對檢查起點（當天的都收）' -f $f.FullName)) }
        if ($noDate) { $W3CProblems.Add(('{0}：有一段欄位標頭沒有 date，那段無法用檢查起點篩選（全部列入），日期範圍也不完整' -f $f.FullName)) }
        if ($noUserField) { $W3CProblems.Add(('{0}：有一段欄位標頭沒有 cs-username 或 sc-status，那段無法檢查「沒登入卻打開要登入的頁面」（CVE-2026-105519）' -f $f.FullName)) }
        if ($noSiteField) { $W3CProblems.Add(('{0}：有一段欄位標頭沒有 s-sitename，分不出是哪個站台，那段無法檢查「沒登入卻打開要登入的頁面」（CVE-2026-105519）' -f $f.FullName)) }
        if ($noMethodField) { Add-Coverage ('{0}：有一段欄位標頭沒有 cs-method：「沒登入卻打開要登入的頁面」一律當成 GET 判斷（只限某些 HTTP 方法的規則可能判錯）' -f $f.FullName) }
        if ($fileLastDate) { $lastDate = $fileLastDate }
        # 證據只複製有期間內紀錄的檔：最新的檔一律讀，但很久沒用的站台，最新的檔可能是幾年前的
        $inRange = $false
        if ($lastLine) {
            $lp = $lastLine.Split(' ')
            $inRange = -not (Test-BeforeSince (Get-Field $lp $lastIdx 'date') (Get-Field $lp $lastIdx 'time'))
        }
        if ($CollectEvidence -and ($f.LastWriteTime -ge $Since.Date -or $inRange)) { $EvidenceFiles.Add($f.FullName) }
    }
    Add-Coverage ("IIS log：{0}，{1} 個檔、{2:N0} 行，日期 {3}～{4}（UTC）" -f $Dir, $files.Count, $lines, $firstDate, $lastDate)
}

foreach ($d in $W3CLogDirs) { Invoke-W3CScan $d }
if ($W3CLogDirs.Count -gt 0) { Add-Coverage 'IIS log 的 date／time 是 UTC，台灣時間要加 8 小時' }
if ($script:HitOverflow -gt 0) { Add-Coverage ("IIS log 命中的明細有上限（紅 {0:N0}、黃 {1:N0} 筆），另有 {2:N0} 筆沒列出；筆數和依來源 IP 的統計是全部的" -f $MaxRedHits, $MaxHits, $script:HitOverflow) }
Add-ProblemList $W3CProblems 'IIS log'

if ($script:W3CRed -gt 0) {
    Add-Finding '紅' 'IIS log' ("{0} 筆請求符合攻擊特徵；最早 {1}（UTC），連線來源（c-ip，網站在代理後面時是代理的位址；真正的來源看 x-forwarded-for 欄）{2} 個" -f $script:W3CRed, $script:W3CFirstRed, $script:W3CRedIps.Count) '03_IIS_log命中.csv'
    if ($script:W3COkRead -gt 0) {
        Add-Finding '紅' 'IIS log' ("{0} 筆讀回攻擊輸出檔成功（200）：攻擊指令很可能有執行。網站若把所有網址都導到同一頁，200 也可能只是一般頁面：請確認網站目錄裡有沒有這個檔、回應大小（sc-bytes）" -f $script:W3COkRead) '03_IIS_log命中.csv'
    }
}
if ($script:W3CYellow -gt 0) {
    Add-Finding '黃' 'IIS log' ("{0} 筆請求有可疑特徵（只符合較弱的規則，弱點掃描器也會這樣）；主要來源 {1}" -f $script:W3CYellow, (Get-TopIps $script:W3CStats 'Yellow')) '03_IIS_log命中.csv'
}
# CVE-2026-105519：沒登入卻打開了要登入的頁面。每個應用程式分開看：整個期間都沒有記到登入帳號的
# （IIS 記不到 Forms 的帳號時，看起來都像沒登入）分不出來，不列
function Add-IpStats([hashtable]$Into, [hashtable]$From) {
    foreach ($k in @($From.Keys)) {
        $s = $From[$k]; $t = $Into[$k]
        if ($null -eq $t) {
            $Into[$k] = [pscustomobject]@{ Red = $s.Red; Yellow = $s.Yellow; First = $s.First; Last = $s.Last; Statuses = (New-Object 'System.Collections.Generic.HashSet[string]' (,[string[]]@($s.Statuses))) }
            continue
        }
        $t.Red += $s.Red; $t.Yellow += $s.Yellow
        if ($s.First -and $s.First -lt $t.First) { $t.First = $s.First }
        if ($s.Last -and $s.Last -gt $t.Last) { $t.Last = $s.Last }
        foreach ($x in $s.Statuses) { [void]$t.Statuses.Add($x) }
    }
}
$anonTotal = 0; $anonMarked = 0; $anonIps = @{}; $anonKept = 0; $anonDropped = 0
# 符合前提的應用程式，加上命中被算到的其他應用程式
$anonApps = New-Object System.Collections.Generic.List[object]
$anonSeen = @{}
foreach ($a in $ExposedApps) { if ($AnonSites.ContainsKey($a.SiteKey)) { $anonApps.Add($a); $anonSeen[$a.SiteKey + '|' + $a.AppUrl] = $true } }
foreach ($as in @($AnonStat.Values)) {
    $k = $as.App.SiteKey + '|' + $as.App.AppUrl
    if ($as.Hits -gt 0 -and -not $anonSeen.ContainsKey($k)) { $anonApps.Add($as.App); $anonSeen[$k] = $true }
}
foreach ($a in $anonApps) {
    $name = $a.Site
    if ($a.AppUrl) { $name = $a.Site + '/' + $a.AppUrl }
    $st = $AnonStat[$a.SiteKey + '|' + $a.AppUrl]
    if (-not $st -or ($st.Ok200 -eq 0 -and $st.Hits -eq 0)) { Add-Coverage ('沒登入卻打開要登入的頁面（CVE-2026-105519）：{0} 期間內沒有對到這個應用程式、回應 200 的紀錄' -f $name); continue }
    if ($st.WithUser -eq 0) {
        Add-Coverage ('沒登入卻打開要登入的頁面（CVE-2026-105519）：{0} 的 IIS log 沒有記到任何登入帳號（cs-username；集區用傳統管線時記不到 Forms 的帳號），分不出有沒有登入，沒有判斷（回應 200 的有 {1:N0} 筆）' -f $name, $st.Ok200)
        continue
    }
    Add-Coverage ('沒登入卻打開要登入的頁面（CVE-2026-105519）：{0} 回應 200 的 {1:N0} 筆裡 {2:N0} 筆有登入帳號；沒登入卻打開要登入的頁面 {3:N0} 筆' -f $name, $st.Ok200, $st.WithUser, $st.Hits)
    if ($st.Hits -eq 0) { continue }
    $anonTotal += $st.Hits; $anonMarked += $st.Marked; $anonDropped += $st.Dropped
    Add-IpStats $anonIps $st.Ips
    foreach ($r in $st.Rows) {
        if ($anonKept -ge $MaxAnonHits) { $anonDropped++; continue }
        $anonKept++; $W3CHits.Add($r)
    }
}
if ($script:AnonUnmapped -gt 0) { Add-Coverage ('沒登入卻打開要登入的頁面（CVE-2026-105519）：集中記錄的 IIS log 有 {0:N0} 筆回應 200 的紀錄，s-sitename 對不到這台的站台（或有同名的站台），沒有判斷' -f $script:AnonUnmapped) }
if ($script:AnonTruncated -gt 0) { Add-Coverage ('沒登入卻打開要登入的頁面（CVE-2026-105519）：{0:N0} 筆回應 200 的紀錄欄位比標頭少（例如寫到一半），沒有判斷' -f $script:AnonTruncated) }
if ($script:AnonMethodUnsure -gt 0) { Add-Coverage ('沒登入卻打開要登入的頁面（CVE-2026-105519）：{0:N0} 筆沒有記錄 HTTP 方法，而且結果依方法而定，沒有列出' -f $script:AnonMethodUnsure) }
if ($anonDropped -gt 0) { Add-Coverage ('沒登入卻打開要登入的頁面：明細每個應用程式最多 {0:N0} 筆、全部最多 {1:N0} 筆，另有 {2:N0} 筆沒列出；筆數與依來源 IP 的統計是全部的' -f $MaxAnonPerApp, $MaxAnonHits, $anonDropped) }
if ($anonTotal -gt 0) {
    $t = '{0} 筆沒登入卻打開了要登入的頁面（回應 200），CVE-2026-105519 的可能跡象' -f $anonTotal
    if ($anonMarked -gt 0) { $t += '，其中 {0} 筆路徑有等價寫法（結尾的點或空白、::$DATA、短檔名之類）' -f $anonMarked }
    $t += '；主要來源 {0}。正常情況沒登入會被轉到登入頁（302）。判斷用的是執行當下的設定：請對照明細的「依據」與佈署紀錄，確認這些頁面當時有沒有另外放行（程式或其他設定），沒有就交給資安窗口' -f (Get-TopIps $anonIps 'Yellow')
    Add-Finding '黃' 'IIS log' $t '03_IIS_log命中.csv'
}
[void](Export-Rows ($W3CHits | Sort-Object date, time) '03_IIS_log命中.csv')
# 依來源 IP：原本規則的紅、黃，加上「沒登入卻打開要登入的頁面」（Anon200）
$ipRows = @(foreach ($ip in @(@($script:W3CStats.Keys) + @($anonIps.Keys) | Select-Object -Unique)) {
    $ws = $script:W3CStats[$ip]; $a2 = $anonIps[$ip]
    $first = ''; $last = ''
    $sts = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($x in @($ws, $a2)) {
        if ($null -eq $x) { continue }
        if ($x.First -and (-not $first -or $x.First -lt $first)) { $first = $x.First }
        if ($x.Last -and $x.Last -gt $last) { $last = $x.Last }
        foreach ($y in $x.Statuses) { [void]$sts.Add($y) }
    }
    $rc = 0; $yc = 0; $ac = 0
    if ($ws) { $rc = $ws.Red; $yc = $ws.Yellow }
    if ($a2) { $ac = $a2.Yellow }
    [pscustomobject]@{ 'c-ip' = $ip; Red = $rc; Yellow = $yc; Anon200 = $ac; First = $first; Last = $last; Statuses = (@($sts | Sort-Object) -join ',') }
})
$byIp = @($ipRows | Sort-Object Red, Yellow, Anon200 -Descending)
[void](Export-Rows $byIp '03_IIS_log命中_依來源IP.csv')

# =====================================================================
Write-Section '4. HTTPERR log'
# =====================================================================
$eld = "$env:WINDIR\System32\LogFiles\HTTPERR"
if ($httpParams -and $httpParams.ErrorLoggingDir) {
    $eld = Join-Path ([Environment]::ExpandEnvironmentVariables($httpParams.ErrorLoggingDir)) 'HTTPERR'
}
$errHits = New-Object System.Collections.Generic.List[object]
$script:ErrRed = 0; $script:ErrYellow = 0; $script:ErrRedKept = 0; $script:ErrReached = 0; $script:ErrUnknown = 0
$script:ErrStats = @{}
$ErrProblems = New-Object System.Collections.Generic.List[string]
# s-reason 是這些的，請求已經交給網站（處理中連線中斷、w3wp 結束或放棄）：不能說「被擋下、沒有執行」
$ReachedAppRx = [regex]::new('^(Connection_Abandoned_By_AppPool|Connection_Abandoned_By_ReqQueue|Connection_Dropped|Connection_Dropped_List_Full|Timer_MinBytesPerSecond|Timer_EntityBody)$', 'IgnoreCase')
# 這些是交給網站之前就結束的（格式錯誤、長度超過、集區停了、排隊逾時、閒置等）；其他的原因（或沒有記錄）算「無法判斷」
$PreAppRx = [regex]::new('^(BadRequest|URL|URL_Length|Verb|Hostname|Header|FieldLength|RequestLength|Number|Forbidden|Invalid_CR/LF|LengthRequired|Precondition|N/A|N/I|Version_N/S|EntityTooLarge|Client_Reset|Timer_HeaderWait|Timer_ConnectionIdle|Timer_ReqQueue|Timer_AppPool|QueueFull|AppOffline|AppPoolTimer|AppShutdown|Disabled|ConnLimit|Connections_Refused)$', 'IgnoreCase')
foreach ($dir in (@($eld) + $ExtraHttpErrDir)) {
    if (-not $dir) { continue }
    if (-not (Test-Path -LiteralPath $dir)) { Add-Coverage "HTTPERR：資料夾不存在 $dir"; continue }
    $enumErr = $null
    $all = @(Get-ChildItem -LiteralPath $dir -Filter '*.log' -File -ErrorAction SilentlyContinue -ErrorVariable enumErr | Sort-Object CreationTime)
    foreach ($er in @($enumErr)) { if ($er) { $ErrProblems.Add(('{0}：列不出檔案（{1}）' -f $dir, (Limit-Text $er.Exception.Message 80))) } }
    # 最後寫入早於檢查起點的檔，裡面不會有之後的紀錄：不讀也不複製。
    # 但 HTTP.sys 正在寫的檔，資料夾清單上的「最後寫入時間」可能還沒更新：最新建立的那個檔一律讀
    $newest = $null; if ($all.Count -gt 0) { $newest = $all[-1] }
    $files = @($all | Where-Object { $_.LastWriteTime -ge $Since -or $_ -eq $newest })
    $lines = 0
    foreach ($f in $files) {
        $idx = @{}; $sr = $null; $noHeader = 0; $noUri = $false; $noDate = $false; $lastLine = ''; $lastIdx = @{}
        try {
            $sr = New-Object System.IO.StreamReader((Open-SharedStream $f.FullName), [System.Text.Encoding]::UTF8, $true)
            $ln = 0
            while ($null -ne ($line = $sr.ReadLine())) {
                $ln++
                if ($line.Length -eq 0) { continue }
                if ($line[0] -eq '#') {
                    if ($line.StartsWith('#Fields:')) {
                        $idx = @{}
                        $names = $line.Substring(8).Trim().Split(' ')
                        for ($i = 0; $i -lt $names.Length; $i++) { $idx[$names[$i]] = $i }
                        if (-not $idx.ContainsKey('cs-uri')) { $noUri = $true }
                        if (-not $idx.ContainsKey('date')) { $noDate = $true }
                    }
                    continue
                }
                $lines++
                if ($idx.Count -eq 0) { $noHeader++; continue }
                $lastLine = $line; $lastIdx = $idx
                # 預先過濾：短的紀錄不符合就跳過；有百分比編碼的先解開再看一次（例如讀回輸出檔時把檔名的字母編碼）
                if ($line.Length -lt 200 -and -not $RxPre.IsMatch($line)) {
                    if ($line.IndexOf('%') -lt 0) { continue }
                    $decLine = ''
                    try { $decLine = [System.Uri]::UnescapeDataString($line) } catch { }
                    if (-not $RxPre.IsMatch($decLine)) { continue }
                }
                $p = $line.Split(' ')
                $d = Get-Field $p $idx 'date'; $tm = Get-Field $p $idx 'time'
                $stamp = ('{0} {1}' -f $d, $tm).Trim()
                if (Test-BeforeSince $d $tm) { continue }
                $uri = Get-Field $p $idx 'cs-uri'
                $cip = Get-Field $p $idx 'c-ip'
                $hits = @(); $lvl = ''
                if ($uri -and $uri -ne '-') {
                    $variants = @($uri)
                    try { $dec = [System.Uri]::UnescapeDataString($uri); if ($dec -ne $uri) { $variants += $dec } } catch { }
                    foreach ($v in $variants) {
                        $q = ''; $s = $v
                        $qi = $v.IndexOf('?')
                        if ($qi -ge 0) { $s = $v.Substring(0, $qi); $q = $v.Substring($qi + 1) }
                        $r = Test-UriRules $s $q
                        foreach ($h in $r.Hits) { if ($hits -notcontains $h) { $hits += $h } }
                        if ($r.Level -eq '紅') { $lvl = '紅' } elseif ($r.Level -and -not $lvl) { $lvl = '黃' }
                    }
                    if ($uri.Length -ge 200 -and -not $lvl) { $hits += '超長網址'; $lvl = '黃' }
                }
                # 來源 IP 不管有沒有網址都要比對
                if (Test-IocIp $cip) { $hits += '來源是已知攻擊 IP'; $lvl = '紅' }
                if (-not $lvl) { continue }
                $reason = Get-Field $p $idx 's-reason'
                $reached = $ReachedAppRx.IsMatch($reason)
                $preApp = $PreAppRx.IsMatch($reason)
                $status = Get-Field $p $idx 'sc-status'
                Update-IpStat $script:ErrStats $cip $lvl $stamp $status
                if ($lvl -eq '紅') {
                    $script:ErrRed++
                    if ($reached) { $script:ErrReached++ } elseif (-not $preApp) { $script:ErrUnknown++ }
                    if ($script:ErrRedKept -ge $MaxRedHits) { continue }
                    $script:ErrRedKept++
                } else {
                    $script:ErrYellow++
                    if ($script:ErrYellow -gt $MaxHits) { continue }
                }
                $toApp = '無法判斷（s-reason 不在已知清單）'
                if ($reached) { $toApp = '可能已送到網站' } elseif ($preApp) { $toApp = '沒有送到網站' }
                $errHits.Add([pscustomobject]@{
                    Level = $lvl; Rules = ($hits -join '、'); date = $d; time = $tm
                    'c-ip' = $cip; 'cs-method' = (Format-Cell (Get-Field $p $idx 'cs-method') 20); 'cs-uri' = (Format-Cell $uri 1200 -Secret)
                    UriLength = $uri.Length; 'sc-status' = $status
                    's-siteid' = (Get-Field $p $idx 's-siteid'); 's-reason' = $reason; ToApp = $toApp
                    LogFile = $f.FullName; Line = $ln
                })
            }
        } catch {
            $ErrProblems.Add(('{0}：讀取失敗（{1}）' -f $f.FullName, (Limit-Text $_.Exception.Message 100)))
        } finally { if ($sr) { $sr.Dispose() } }
        if ($noHeader -gt 0) { $ErrProblems.Add(('{0}：{1:N0} 行沒有欄位標頭（#Fields），沒有檢查' -f $f.FullName, $noHeader)) }
        if ($noUri) { $ErrProblems.Add(('{0}：有一段欄位標頭沒有 cs-uri，那段只比對來源 IP' -f $f.FullName)) }
        if ($noDate) { $ErrProblems.Add(('{0}：有一段欄位標頭沒有 date，那段無法用檢查起點篩選（全部列入）' -f $f.FullName)) }
        # 證據只複製有期間內紀錄的檔（最新的檔一律讀，但可能是很久以前的）
        $inRange = $false
        if ($lastLine) {
            $lp = $lastLine.Split(' ')
            $inRange = -not (Test-BeforeSince (Get-Field $lp $lastIdx 'date') (Get-Field $lp $lastIdx 'time'))
        }
        if ($CollectEvidence -and ($f.LastWriteTime -ge $Since -or $inRange)) { $EvidenceFiles.Add($f.FullName) }
    }
    $oldestNote = '沒有檔案'
    if ($all.Count -gt 0) { $oldestNote = '最舊的檔 {0} 建立於 {1}' -f $all[0].Name, (Format-Time $all[0].CreationTime) }
    Add-Coverage ("HTTPERR：{0}，讀了 {1} 個檔（另有 {2} 個最後寫入在檢查起點之前，略過）、{3:N0} 行；{4}" -f $dir, $files.Count, ($all.Count - $files.Count), $lines, $oldestNote)
}
$r1 = $script:ErrRed
$y1 = $script:ErrYellow
if ($r1 -gt $script:ErrRedKept) { Add-Coverage ("HTTPERR 紅色命中 {0:N0} 筆，明細只列前 {1:N0} 筆" -f $r1, $MaxRedHits) }
if ($y1 -gt $MaxHits) { Add-Coverage ("HTTPERR 黃色命中 {0:N0} 筆，明細只列前 {1:N0} 筆" -f $y1, $MaxHits) }
Add-ProblemList $ErrProblems 'HTTPERR'
if ($r1 -gt 0) {
    $t = '{0} 筆 HTTPERR 紀錄符合攻擊特徵：有人對這台發動過攻擊' -f $r1
    $blocked = $r1 - $script:ErrReached - $script:ErrUnknown
    if ($blocked -gt 0) { $t += '；其中 {0} 筆被 HTTP.sys 擋下或沒有送到網站' -f $blocked }
    if ($script:ErrReached -gt 0) {
        $t += '；{0} 筆是請求交給網站後連線中斷或被放棄（s-reason 是 Connection_Abandoned、Connection_Dropped 等），請求可能已送到網站：請對照同一時間的 IIS log 和 w3wp 啟動的程式' -f $script:ErrReached
    }
    if ($script:ErrUnknown -gt 0) {
        $t += '；{0} 筆的 s-reason 沒有記錄或不認得，無法判斷有沒有送到網站：請對照 IIS log' -f $script:ErrUnknown
    }
    Add-Finding '紅' 'HTTPERR' $t '04_HTTPERR命中.csv'
}
if ($y1 -gt 0) {
    Add-Finding '黃' 'HTTPERR' ("{0} 筆 HTTPERR 紀錄有可疑特徵；主要來源 {1}" -f $y1, (Get-TopIps $script:ErrStats 'Yellow')) '04_HTTPERR命中.csv'
}
[void](Export-Rows ($errHits | Sort-Object date, time) '04_HTTPERR命中.csv')


# =====================================================================
Write-Section '5. Temporary ASP.NET Files'
# =====================================================================
$Latin1 = [System.Text.Encoding]::GetEncoding(28591)
$Utf16 = [System.Text.Encoding]::Unicode
# cmd.exe 要有單字邊界：程式裡的 cmd.ExecuteNonQuery() 不算
# nemesiis 只認攻擊工具的標記（單一個 nemesiis 會連「NemesIIS 公告」這類網頁的編譯產物都算進去）
$RxStrongBin = [regex]::new('whoami|nemesiis-(rce|cmd|end)|__nemesiis|winsxs|aspnet_webadmin|autogenkeys|certutil|-encodedcommand|invoke-expression|cmd\.exe\b|godpotato|xmrig|moneroocean|o_[a-z0-9]{6}\.txt', 'IgnoreCase')
# 合法程式也常用的（下載功能、呼叫外部 API）：只在 12/8 之後新建的檔案列黃
$RxWeakBin = [regex]::new('Microsoft\.VisualBasic|ProcessStartInfo|WebClient|DownloadString|DownloadFile|powershell', 'IgnoreCase')

# 檔案內容的三種讀法（單位元組、UTF-16 從偶數位置、從奇數位置）：每個檔只解一次，強弱兩組規則共用
function Get-TextViews([byte[]]$Bytes) {
    $views = New-Object System.Collections.Generic.List[string]
    $views.Add($Latin1.GetString($Bytes))
    if ($Bytes.Length -gt 2) {
        $views.Add($Utf16.GetString($Bytes, 0, $Bytes.Length - ($Bytes.Length % 2)))
        $views.Add($Utf16.GetString($Bytes, 1, ($Bytes.Length - 1) - (($Bytes.Length - 1) % 2)))
    }
    return ,$views
}
function Get-BinMatches($Views, [regex]$Rx) {
    $found = @()
    foreach ($v in $Views) {
        foreach ($m in $Rx.Matches($v)) {
            $w = $m.Value.ToLowerInvariant()
            if ($found -notcontains $w) { $found += $w }
        }
    }
    return ,$found
}

$roots = @(
    "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files",
    "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files",
    "$env:WINDIR\Microsoft.NET\Framework64\v2.0.50727\Temporary ASP.NET Files",
    "$env:WINDIR\Microsoft.NET\Framework\v2.0.50727\Temporary ASP.NET Files"
) + @($TempAspNetRoots)
$roots += @(Get-Item -Path "$env:SystemDrive\Users\*\AppData\Local\Temp\Temporary ASP.NET Files" -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
$roots += @(Get-Item -Path "$env:WINDIR\ServiceProfiles\*\AppData\Local\Temp\Temporary ASP.NET Files" -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
$roots = @($roots | Where-Object { $_ } | Sort-Object -Unique)

$tafRows = New-Object System.Collections.Generic.List[object]
$tafCount = @{}
$tafUnread = 0; $tafBig = 0; $tafEnumErr = @()
$scanExt = @('.dll', '.compiled', '.vb', '.cs', '.cmdline', '.out', '.err', '.tmp')
foreach ($root in $roots) {
    if (-not (Test-Path -LiteralPath $root)) { continue }
    $new = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue -ErrorVariable +tafEnumErr |
        Where-Object { $_.LastWriteTime -ge $Since -or $_.CreationTime -ge $Since })
    Add-Coverage ("Temporary ASP.NET Files：{0}，期間內新增或修改 {1} 個檔" -f $root, $new.Count)
    foreach ($f in $new) {
        $day = $f.CreationTime.ToString('yyyy-MM-dd', $Inv)
        $tafCount[$day] = 1 + [int]$tafCount[$day]
        $reasons = @(); $lvl = ''
        # 12/8 之後新建或修改的（建立時間較早、之後被改寫的也算）
        $newer = ($f.CreationTime -ge $ExposureStart -or $f.LastWriteTime -ge $ExposureStart)
        if ($f.Name -like 'App_Web_default.aspx.*' -and $newer) {
            $reasons += '檔名像攻擊目標 default.aspx 的編譯產物'; $lvl = '黃'
        }
        if ($scanExt -contains $f.Extension.ToLowerInvariant() -and $f.Length -gt 16MB) {
            $tafBig++; $reasons += '超過 16 MB，沒有檢查內容'
        } elseif ($scanExt -contains $f.Extension.ToLowerInvariant()) {
            try {
                $bytes = Read-SharedBytes $f.FullName
                $views = Get-TextViews $bytes
                $strong = Get-BinMatches $views $RxStrongBin
                if ($strong.Count -gt 0) {
                    # 攻擊專屬的字樣（攻擊目標 aspnet_webadmin、攻擊工具、輸出檔名）一個就紅；
                    # 常見字樣（whoami、cmd.exe、單獨的 winsxs 等：維護用的網頁也可能有）要兩個以上才紅
                    $specific = @($strong | Where-Object { $_ -match '^(nemesiis-(rce|cmd|end)|__nemesiis|aspnet_webadmin|autogenkeys|godpotato|xmrig|moneroocean|o_[a-z0-9]{6}\.txt)$' })
                    if ($specific.Count -gt 0 -or $strong.Count -ge 2) { $reasons += ('含 ' + ($strong -join '、')); $lvl = '紅' }
                    else { $reasons += ('含 ' + ($strong -join '、') + '（只有一個常見字樣，合法程式也可能有）'); if (-not $lvl) { $lvl = '黃' } }
                }
                if ($newer) {
                    $weak = Get-BinMatches $views $RxWeakBin
                    if ($weak.Count -gt 0) {
                        $reasons += ('含 ' + ($weak -join '、') + '（12/8 之後新建或修改）')
                        if (-not $lvl) { $lvl = '黃' }
                    }
                }
                if ($f.Extension -eq '.compiled') {
                    $xmlText = [System.Text.Encoding]::UTF8.GetString($bytes)
                    $m = [regex]::Match($xmlText, 'virtualPath="([^"]*)"')
                    if ($m.Success) {
                        $vp = $m.Groups[1].Value
                        if ($vp -match ('(?i)winsxs|aspnet_webadmin|[' + $QuoteChars + $SepChars + ']|/\.{3,}') -or $vp.Length -ge 250) {
                            $reasons += ('virtualPath 異常：' + (Limit-Text (Hide-Secret $vp) 300)); $lvl = '紅'
                        }
                    }
                }
            } catch {
                $tafUnread++
                $reasons += ('讀不到內容：' + (Limit-Text $_.Exception.Message 60))
                if ($newer -and -not $lvl) { $lvl = '黃' }
            }
        }
        if (-not $lvl) { continue }
        $tafRows.Add([pscustomobject]@{
            Level = $lvl; Reasons = ($reasons -join '；'); Path = $f.FullName; Size = $f.Length
            Created = (Format-Time $f.CreationTime); Modified = (Format-Time $f.LastWriteTime); SHA256 = (Get-SharedHash $f.FullName)
        })
        if ($CollectEvidence) { $EvidenceFiles.Add($f.FullName) }
    }
}
if ($tafUnread -gt 0) { Add-Coverage ("Temporary ASP.NET Files：{0} 個檔讀不到內容（12/8 之後新建或修改的已列黃）" -f $tafUnread) }
if ($tafBig -gt 0) { Add-Coverage ("Temporary ASP.NET Files：{0} 個檔超過 16 MB，沒有檢查內容" -f $tafBig) }
if (@($tafEnumErr).Count -gt 0) { Add-Coverage ("Temporary ASP.NET Files：有 {0} 個路徑讀不到，裡面的檔沒有檢查" -f @($tafEnumErr).Count) }
if ($tafCount.Count -gt 0) {
    Add-Coverage ('Temporary ASP.NET Files 每天新增檔數（編譯活動，佈署當天會多）：' + ((($tafCount.GetEnumerator() | Sort-Object Name) | ForEach-Object { '{0}={1}' -f $_.Name, $_.Value }) -join '、'))
}
$tr = @($tafRows | Where-Object { $_.Level -eq '紅' }).Count
$ty = @($tafRows | Where-Object { $_.Level -eq '黃' }).Count
if ($tr -gt 0) { Add-Finding '紅' 'Temporary ASP.NET Files' ("{0} 個編譯產物含攻擊特徵：不要清除這個資料夾" -f $tr) '05_Temporary_ASPNET_Files.csv' }
if ($ty -gt 0) { Add-Finding '黃' 'Temporary ASP.NET Files' ("{0} 個 12/8 之後的編譯產物需要判讀" -f $ty) '05_Temporary_ASPNET_Files.csv' }
[void](Export-Rows ($tafRows | Sort-Object Created) '05_Temporary_ASPNET_Files.csv')

# =====================================================================
Write-Section '6. 已知攻擊檔案、網站目錄'
# =====================================================================
$fileRows = New-Object System.Collections.Generic.List[object]
$fileEnumErr = New-Object System.Collections.Generic.List[string]
# 網站目錄：巢狀的（網站底下的虛擬目錄）只掃一次。不存在的寫進缺口；存在但讀不到的（例如網路路徑）算資料不完整
$scanRoots = @()
foreach ($wr in @($WebRoots | Where-Object { $_ } | Sort-Object Length)) {
    try { [void](Get-Item -LiteralPath $wr -Force -ErrorAction Stop) }
    catch [System.Management.Automation.ItemNotFoundException] { Add-Coverage "網站目錄不存在（IIS 設定還指著它）：$wr"; continue }
    catch { $fileEnumErr.Add(('{0}（讀不到：{1}）' -f $wr, (Limit-Text $_.Exception.Message 80))); continue }
    # 整顆磁碟當網站目錄的不逐檔掃，也不能拿來把底下的網站去重（不然兩邊都沒掃到）
    if ($wr.TrimEnd('\').Length -le 3) { Add-Coverage "網站目錄是整顆磁碟（$wr），略過逐檔檢查"; continue }
    $inside = $false
    foreach ($sr in $scanRoots) { if ($wr.TrimEnd('\').StartsWith($sr.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { $inside = $true; break } }
    if (-not $inside) { $scanRoots += $wr }
}
function Test-InScanRoot([string]$Path) {
    foreach ($r in $scanRoots) { if ($Path.StartsWith($r.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    return $false
}

$iocDirs = @(
    @{ Path = "$env:WINDIR\Temp"; Depth = 6 },
    @{ Path = "$env:WINDIR\ServiceProfiles"; Depth = 6 },
    @{ Path = $env:ProgramData; Depth = 2 },
    @{ Path = $env:PUBLIC; Depth = 3 },
    @{ Path = "$env:SystemDrive\PerfLogs"; Depth = 3 }
)
# inetpub：logs 不進去（log 另外檢查；檔案很多，走完再排除很慢）
$inetpubDir = "$env:SystemDrive\inetpub"
if (Test-Path -LiteralPath $inetpubDir) {
    $iocDirs += @{ Path = $inetpubDir; Depth = 0 }
    foreach ($sub in @(Get-ChildItem -LiteralPath $inetpubDir -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ine 'logs' })) {
        $iocDirs += @{ Path = $sub.FullName; Depth = 5 }
    }
}
foreach ($u in @(Get-Item -Path "$env:SystemDrive\Users\*\AppData\Local\Temp" -Force -ErrorAction SilentlyContinue)) {
    $iocDirs += @{ Path = $u.FullName; Depth = 4 }
}
$execExtRx = [regex]::new('\.(exe|dll|ps1|psm1|bat|cmd|vbs|js|jse|hta|scr|aspx|ashx|asmx)$', 'IgnoreCase')
foreach ($d in $iocDirs) {
    if (-not $d.Path -or -not (Test-Path -LiteralPath $d.Path)) { continue }
    $enumErr = $null
    # 邊列邊篩：只留期間內新增或修改的檔，和不管時間都要看的系統程式名字
    $items = @(Get-ChildItem -LiteralPath $d.Path -Recurse -Depth $d.Depth -File -Force -ErrorAction SilentlyContinue -ErrorVariable enumErr |
        Where-Object { $_.CreationTime -ge $Since -or $_.LastWriteTime -ge $Since -or $SystemBinaryNames -contains $_.Name.ToLowerInvariant() })
    if (@($enumErr).Count -gt 0) { $fileEnumErr.Add(('{0}（{1} 個路徑）' -f $d.Path, @($enumErr).Count)) }
    foreach ($f in $items) {
        if (Test-OwnOutput $f.FullName) { continue }
        $lvl = ''; $why = ''
        $nm = $f.Name.ToLowerInvariant()
        $isNew = ($f.CreationTime -ge $Since -or $f.LastWriteTime -ge $Since)
        # 網站目錄（例如 inetpub\wwwroot）裡的檔交給下面「網站目錄」那段判斷（有佈署批次的判斷）；這裡只看系統程式的名字
        $inWeb = Test-InScanRoot $f.FullName
        if ($IocFileNameRx.IsMatch($f.Name) -and $isNew -and -not $inWeb) { $lvl = '紅'; $why = '檔名符合已知攻擊留下的檔案' }
        elseif ($SystemBinaryNames -contains $nm) { $lvl = '紅'; $why = '系統程式的名字放在不該出現的位置' }
        elseif ($inWeb) { continue }
        elseif ($LolbinNames -contains $nm -and $isNew) { $lvl = '黃'; $why = '系統工具的複本放在暫存或公用資料夾（就算有微軟簽章也要確認）' }
        elseif ($execExtRx.IsMatch($f.Name) -and $isNew -and
                -not ($f.Extension -ieq '.dll' -and $f.FullName -match '\\VBCSCompiler\\AnalyzerAssemblyLoader\\') -and
                -not (Test-MicrosoftSigned $f.FullName)) { $lvl = '黃'; $why = '期間內新建或修改、沒有微軟簽章的可執行檔或指令檔' }
        if (-not $lvl) { continue }
        $fileRows.Add((New-FileRow $lvl $why $f $true))
        if ($CollectEvidence) { $EvidenceFiles.Add($f.FullName) }
    }
}

# 網站目錄：期間內新增或修改的程式檔、webshell 特徵
$codeExtRx = [regex]::new('\.(aspx|ashx|asmx|asax|ascx|master|config|cs|vb|cshtml|vbhtml|svc|soap|rem|asp|php|jsp|dll|exe|ps1|bat|cmd)$', 'IgnoreCase')
# 強特徵（紅）：網頁程式幾乎不會有；弱特徵（只寫進原因）：合法程式也常用
$shellStrongRx = [regex]::new('cmd\.exe\b|WScript\.Shell|eval\s*\(\s*Request|Execute\s*\(\s*Request|FromBase64String\s*\(\s*Request|Assembly\.Load\s*\(\s*(Convert\.FromBase64String|Request)|-encodedcommand|whoami', 'IgnoreCase')
$shellWeakRx = [regex]::new('ProcessStartInfo|Process\.Start|CreateObject\s*\(|Assembly\.Load\s*\(|powershell', 'IgnoreCase')
$webExecRx = [regex]::new('\.(aspx|ashx|asmx|asax|ascx|master|cs|vb|cshtml|vbhtml|svc|soap|rem|asp|php|jsp)$', 'IgnoreCase')
$webDayCount = @{}
foreach ($wr in $scanRoots) {
    $cands = New-Object System.Collections.Generic.List[object]
    $enumErr = $null
    # 邊列邊篩，只留期間內新增或修改的檔和 zz_probe.txt（大網站不必把所有檔案都放進記憶體）
    $webFiles = @(Get-ChildItem -LiteralPath $wr -Recurse -File -Force -ErrorAction SilentlyContinue -ErrorVariable enumErr |
        Where-Object { $_.CreationTime -ge $Since -or $_.LastWriteTime -ge $Since -or $_.Name -ieq 'zz_probe.txt' })
    if (@($enumErr).Count -gt 0) { $fileEnumErr.Add(('{0}（{1} 個路徑）' -f $wr, @($enumErr).Count)) }
    foreach ($f in $webFiles) {
        if (Test-OwnOutput $f.FullName) { continue }
        $recent = ($f.CreationTime -ge $Since -or $f.LastWriteTime -ge $Since)
        # 攻擊者會把指令輸出寫進網站目錄，再從網址讀回來
        if ($f.Name -ieq 'zz_probe.txt' -or ($recent -and $IocFileNameRx.IsMatch($f.Name))) {
            $fileRows.Add((New-FileRow '紅' '網站目錄裡有已知攻擊留下的檔案' $f $true))
            if ($CollectEvidence) { $EvidenceFiles.Add($f.FullName) }
            continue
        }
        if ($recent -and $codeExtRx.IsMatch($f.Name)) { $cands.Add($f) }
    }
    # 同一分鐘一起變更很多檔，多半是佈署：每個網站彙總成一行黃（請對照佈署紀錄）；webshell 通常是單一檔案
    $batch = @{}
    foreach ($f in $cands) {
        $t = $f.LastWriteTime; if ($f.CreationTime -gt $t) { $t = $f.CreationTime }
        $k = $t.ToString('yyyy-MM-dd HH:mm', $Inv); $batch[$k] = 1 + [int]$batch[$k]
    }
    $siteBatches = @{}
    foreach ($f in $cands) {
        $t = $f.LastWriteTime; if ($f.CreationTime -gt $t) { $t = $f.CreationTime }
        $k = $t.ToString('yyyy-MM-dd HH:mm', $Inv)
        $day = $t.ToString('yyyy-MM-dd', $Inv); $webDayCount[$day] = 1 + [int]$webDayCount[$day]
        $isBatch = ($batch[$k] -ge 10)
        if ($isBatch) { $lvl = ''; $why = ('同一分鐘有 {0} 個檔一起變更（疑似佈署）' -f $batch[$k]); $siteBatches[$k] = $batch[$k] }
        else { $lvl = '黃'; $why = '單獨新增或修改的程式檔' }
        $isBin = ($f.Extension -in '.dll', '.exe')
        if (-not $isBin -and $f.Length -le 4MB) {
            try {
                $txt = Get-TextFromBytes (Read-SharedBytes $f.FullName)
                $m = $shellStrongRx.Match($txt)
                # 只有 IIS 會執行的檔案才可能是 webshell；指令檔、設定檔列黃
                if ($m.Success -and $webExecRx.IsMatch($f.Name)) { $lvl = '紅'; $why = '內容有 webshell 特徵：' + $m.Value }
                elseif ($m.Success) { $lvl = '黃'; $why = ('網站目錄裡的指令檔或設定檔，內容有 {0}（IIS 不會執行它，但請確認是誰放的）' -f $m.Value) }
                elseif ($lvl) { $m2 = $shellWeakRx.Match($txt); if ($m2.Success) { $why += '；內容有 ' + $m2.Value } }
            } catch { $why += '；讀不到內容' }
        } elseif ($isBin) { $why += '；DLL／EXE 沒有檢查內容（已算雜湊，可和佈署的版本比對）' }
        else { $why += '；超過 4 MB，沒有檢查內容' }
        # 佈署批次裡的 DLL／EXE 也算雜湊：沒有檢查內容，至少留下能比對的指紋
        $fileRows.Add((New-FileRow $lvl $why $f (($lvl -ne '') -or $isBin)))
        if ($CollectEvidence -and $lvl) { $EvidenceFiles.Add($f.FullName) }   # 紅、黃（單獨變更的檔）都複製；佈署批次裡的不複製
    }
    if ($siteBatches.Count -gt 0) {
        $desc = @($siteBatches.GetEnumerator() | Sort-Object Name | ForEach-Object { '{0} 共 {1} 檔' -f $_.Name, $_.Value }) -join '、'
        Add-Finding '黃' '檔案' ("{0}：期間內有 {1} 批大量變更（{2}），疑似佈署，請對照佈署紀錄" -f $wr, $siteBatches.Count, (Limit-Text $desc 300)) '06_可疑檔案.csv'
    }
}
if ($fileEnumErr.Count -gt 0) {
    Add-Coverage ('檔案檢查：有些資料夾讀不到，裡面的檔沒有檢查：' + (Limit-Text ($fileEnumErr -join '、') 400))
    Add-Finding '黃' '資料不完整' ('檔案檢查：{0} 個資料夾裡有讀不到的子資料夾（見「資料範圍與缺口」）' -f $fileEnumErr.Count) ''
}
if ($webDayCount.Count -gt 0) {
    Add-Coverage ('網站目錄每天新增或修改的程式檔數（對照佈署日期）：' + ((($webDayCount.GetEnumerator() | Sort-Object Name) | ForEach-Object { '{0}={1}' -f $_.Name, $_.Value }) -join '、'))
}
$fr = @($fileRows | Where-Object { $_.Level -eq '紅' })
$fy = @($fileRows | Where-Object { $_.Level -eq '黃' })
foreach ($x in ($fr | Select-Object -First 20)) { Add-Finding '紅' '檔案' ('{0}：{1}' -f $x.Reason, $x.Path) '06_可疑檔案.csv' }
if ($fr.Count -gt 20) { Add-Finding '紅' '檔案' ("另有 {0} 個紅色檔案" -f ($fr.Count - 20)) '06_可疑檔案.csv' }
if ($fy.Count -gt 0) { Add-Finding '黃' '檔案' ("{0} 個新增或修改的程式檔、可執行檔要判讀（先對照佈署日期）" -f $fy.Count) '06_可疑檔案.csv' }
[void](Export-Rows ($fileRows | Sort-Object Created) '06_可疑檔案.csv')


# =====================================================================
Write-Section '7. 事件紀錄'
# =====================================================================
$evRows = New-Object System.Collections.Generic.List[object]
function Add-EventRow($Level, $Area, $Event, [string]$Detail) {
    if ($null -eq $Event) { return }
    $evRows.Add([pscustomobject]@{
        Level = $Level; Area = $Area; Time = (Format-Time $Event.TimeCreated); Log = $Event.LogName
        Provider = $Event.ProviderName; Id = $Event.Id; RecordId = $Event.RecordId; Detail = (Format-Cell $Detail 600 -Secret)
    })
}
# ASP.NET 事件：攻擊目標的路徑字樣在訊息哪裡都算；引號、換行字元、VB 片段只看網址那一行
# （中文的錯誤訊息常有彎引號；VB 網站編譯失敗時，訊息裡本來就有 End Sub）
$aspStrongRx = [regex]::new('winsxs|aspnet_webadmin|nemesiis-(rce|cmd|end)|__nemesiis|/\.{3,}', 'IgnoreCase')
# 和 IIS log 的標準一致：網址裡只有 Unicode 引號是黃；有換行字元、VB 片段或程式碼字樣才紅（編碼過的寫法也算）
$aspUrlStrongRx = [regex]::new("[$SepChars]|%e2%80%a[89]|%u202[89]|end(\s|\+|%20)+sub|shared(\s|\+|%20)+sub|sub(\s|\+|%20)+new|httpcontext\.current|writeall(bytes|text|lines)|frombase64string|processstartinfo", 'IgnoreCase')
$aspUrlQuoteRx = [regex]::new("[$QuoteChars]|%e2%80%9[cd]|%ef%bc%82|%u201[cd]|%uff02", 'IgnoreCase')
function Test-AspMessage([string]$Msg) {
    if ($aspStrongRx.IsMatch($Msg)) { return '紅' }
    $quote = $false
    foreach ($l in ($Msg -split "`r?`n")) {
        if ($l -notmatch '://') { continue }
        if ($aspUrlStrongRx.IsMatch($l)) { return '紅' }
        if ($aspUrlQuoteRx.IsMatch($l)) { $quote = $true }
    }
    if ($quote) { return '黃引號' }
    # 「Cannot use a leading .. to exit above the top directory」：弱點掃描也會造成
    if ($Msg -match '(?i)leading \.\.') { return '黃' }
    return ''
}

# 紀錄保留到哪一天（順便確認讀得到）
$logReadable = @{}
foreach ($ln in 'Application', 'System', 'Security', 'Windows PowerShell', 'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-Sysmon/Operational') {
    $logReadable[$ln] = $false
    try {
        $o = Get-WinEvent -LogName $ln -MaxEvents 1 -Oldest -ErrorAction Stop
        $logReadable[$ln] = $true
        $note = ''
        if ($o.TimeCreated -gt $Since) { $note = '（比檢查起點晚：更早的紀錄已被覆蓋）' }
        Add-Coverage ("事件紀錄 {0}：最早 {1}{2}" -f $ln, (Format-Time $o.TimeCreated), $note)
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingLogsFound*') { Add-Coverage "事件紀錄 ${ln}：這台沒有" }
        elseif ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { Add-Coverage "事件紀錄 ${ln}：是空的" }
        else { Add-Coverage ("事件紀錄 {0}：讀不到（{1}）" -f $ln, (Limit-Text $_.Exception.Message 80)) }
    }
}

# ASP.NET：1309 未處理例外、1310 編譯或設定錯誤、1315／1316 驗證失敗
$asp = Get-WinEventSafe -Filter @{ LogName = 'Application'; Id = 1309, 1310, 1315, 1316; StartTime = $Since } -Max 20000 -Label 'ASP.NET 事件'
$vsFail = @{}
foreach ($e in @($asp)) {
    if ($e.ProviderName -notlike 'ASP.NET*') { continue }
    $msg = [string]$e.Message
    $al = Test-AspMessage $msg
    if ($al -eq '紅') { Add-EventRow '紅' 'ASP.NET 錯誤有攻擊特徵' $e $msg; continue }
    if ($al -eq '黃引號') { Add-EventRow '黃' 'ASP.NET 錯誤的網址裡有 Unicode 引號（沒有換行字元或程式碼片段）' $e $msg; continue }
    if ($al -eq '黃') { Add-EventRow '黃' 'ASP.NET 路徑往上跳出網站（弱點掃描也會這樣）' $e $msg; continue }
    if ($e.Id -eq 1310 -and $e.TimeCreated -ge $ExposureStart) { Add-EventRow '黃' 'ASP.NET 編譯或設定錯誤' $e $msg; continue }
    if ($e.Id -eq 1316) { $k = $e.TimeCreated.ToString('yyyy-MM-dd', $Inv); $vsFail[$k] = 1 + [int]$vsFail[$k] }
}
foreach ($k in $vsFail.Keys) {
    if ($vsFail[$k] -ge 5) {
        Add-Finding '黃' '事件紀錄' ("{0} 有 {1} 筆 ViewState／驗證失敗（1316）：可能有人拿偷到的 machineKey 試做 ViewState" -f $k, $vsFail[$k]) '07_事件紀錄.csv'
    }
}

# w3wp 當掉、集區異常
# 只取 w3wp 的：1000／1001 在來源端用事件資料比對；1026（.NET Runtime）只能看訊息內容
# （Get-WinEventSafe 回傳的已經是陣列，不要再用 @() 包它的呼叫，會變成陣列裡裝陣列）
$c1000 = Get-WinEventSafe -Filter @{ LogName = 'Application'; Id = 1000, 1001; Data = 'w3wp.exe'; StartTime = $Since } -Label 'w3wp 當掉事件（1000／1001）'
$net1026 = Get-WinEventSafe -Filter @{ LogName = 'Application'; ProviderName = '.NET Runtime'; Id = 1026; StartTime = $Since } -Max 20000 -Label '.NET 未處理例外（1026）'
$crash = @(@($c1000) + @(@($net1026) | Where-Object { $_.Message -match 'w3wp' }))
foreach ($e in @($crash)) { Add-EventRow '黃' 'w3wp 當掉' $e $e.Message }
$was = Get-WinEventSafe -Filter @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WAS'; Id = 5002, 5009, 5010, 5011, 5013; StartTime = $Since } -Label 'WAS 事件'
foreach ($e in @($was)) { Add-EventRow '黃' '集區異常' $e $e.Message }

# 新服務、清除紀錄
$svcNew = Get-WinEventSafe -Filter @{ LogName = 'System'; ProviderName = 'Service Control Manager'; Id = 7045; StartTime = $Since } -Label '新服務（7045）'
foreach ($e in @($svcNew)) {
    $msg = [string]$e.Message
    $lvl = '黃'
    if ($SuspiciousDirRx.IsMatch($msg) -or $AttackCmdRx.IsMatch($msg)) { $lvl = '紅' }
    elseif ($e.TimeCreated -lt $ExposureStart) { $lvl = '' }   # 12/8 之前的只列在 CSV
    Add-EventRow $lvl '新安裝的服務' $e $msg
}
$clr = Get-WinEventSafe -Filter @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Eventlog'; Id = 104; StartTime = $Since } -Label '紀錄清除（104）'
foreach ($e in @($clr)) { Add-EventRow '紅' '事件紀錄被清除' $e $e.Message }

# Security：清除、帳號、群組、排程
$sec = Get-WinEventSafe -Filter @{ LogName = 'Security'; Id = 1102, 4720, 4722, 4724, 4728, 4732, 4756, 4698, 4702; StartTime = $Since } -Label 'Security 帳號／排程事件'
foreach ($e in @($sec)) {
    $lvl = '黃'; $area = '帳號或群組變更'; $detail = [string]$e.Message
    if ($e.Id -eq 1102) { $lvl = '紅'; $area = '安全性紀錄被清除' }
    if ($e.Id -in 4698, 4702) {
        $dd = Get-EventData $e
        $tn = [string]$dd['TaskName']; $tc = [string]$dd['TaskContent'] + [string]$dd['TaskContentNew']
        $area = '排程建立或修改'; $detail = "$tn  $tc"
        if ($AttackCmdRx.IsMatch($tc) -or $SuspiciousDirRx.IsMatch($tc)) { $lvl = '紅' }
        elseif ($e.Id -eq 4698 -and $tn -notlike '\Microsoft\*') { $area = '新建排程' }
        else { continue }   # Windows 自己的排程經常更新，不列
    }
    if ($e.Id -eq 4732) {
        $dd = Get-EventData $e
        if ($dd['TargetSid'] -eq 'S-1-5-32-544') { $lvl = '紅'; $area = '有人被加進 Administrators' }
    }
    if ($e.Id -eq 4720) { $area = '新建本機帳號' }
    if ($lvl -eq '黃' -and $e.TimeCreated -lt $ExposureStart) { $lvl = '' }   # 12/8 之前的只列在 CSV
    Add-EventRow $lvl $area $e $detail
}

# w3wp 啟動的程式（4688，要有開程序建立稽核）
# 事件查詢的字串比對不分大小寫（開發區實測：只差大小寫的兩個條件會查到同一筆事件）：
# 只需要真的不同的寫法——Windows 目錄的兩個位置、執行中 w3wp 的實際路徑，加上期間內最早、最近的 4688 裡出現過的
$w3Paths = New-Object System.Collections.Generic.List[string]
$w3Seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
function Add-W3Path([string]$P) { if ($P -and $w3Seen.Add($P)) { $w3Paths.Add($P) } }
foreach ($wb in @($env:WINDIR.TrimEnd('\'), 'C:\Windows')) {
    foreach ($sd in 'System32', 'SysWOW64') { Add-W3Path ('{0}\{1}\inetsrv\w3wp.exe' -f $wb, $sd) }
}
foreach ($wp in $w3) { Add-W3Path ([string]$wp.ExecutablePath) }
# 查詢用的時間一律用固定格式（地區設定的時間分隔符號、曆法會讓查詢的時間錯掉）
$sinceUtc = $Since.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'.000Z'", $Inv)
# 路徑很多時分批查（一次查詢的條件太多會被拒絕）；路徑裡有單引號的不能放進查詢字串
function Get-ChildEvents([string]$LogName, [int]$EventId, [string]$Field, [string]$Label) {
    $all = New-Object System.Collections.Generic.List[object]
    # 同一筆事件被不同批次查到時只算一次（用事件編號判斷）
    $seenIds = New-Object 'System.Collections.Generic.HashSet[long]'
    $paths = @($w3Paths | Where-Object { $_ -notmatch "'" })
    for ($i = 0; $i -lt $paths.Count; $i += 8) {
        $chunk = @($paths[$i..([Math]::Min($i + 7, $paths.Count - 1))])
        $cond = ($chunk | ForEach-Object { "Data[@Name='$Field']='$_'" }) -join ' or '
        $xp = "*[System[(EventID=$EventId) and TimeCreated[@SystemTime>='$sinceUtc']] and EventData[$cond]]"
        foreach ($e in (Get-WinEventSafe -LogName $LogName -XPath $xp -Max 20000 -Label $Label)) {
            if ($null -eq $e.RecordId -or $seenIds.Add([long]$e.RecordId)) { $all.Add($e) }
        }
    }
    return ,$all
}

# 網頁編譯的暫存位置：預設的 Temporary ASP.NET Files，加上 web.config 指定的 tempDirectory
$compileDirParts = @('Temporary ASP\.NET Files') + @($TempAspNetRoots | ForEach-Object { [regex]::Escape($_.TrimEnd('\')) })
$CompileDirsRx = [regex]::new(($compileDirParts -join '|'), 'IgnoreCase')
$script:ChildStats = @{ page = 0; other = 0; nocmd = 0; ancm = 0; dotnet = 0; app = 0 }

# w3wp 的子程序：回傳 @(等級, 說明, 是否例行)；等級是空字串表示正常（只計數）
# 「例行」的黃（網頁編譯）在 12/8 之前只列在 CSV；不尋常的（設定以外的程式、少見的編譯命令列）不論日期都列出
function Get-ChildVerdict([string]$Image, [string]$Cmd) {
    # 先看攻擊特徵：符合就是紅，不管它是不是平常會出現的程式
    if ($AttackCmdRx.IsMatch($Cmd + ' ' + (Get-DecodedCommand $Cmd)) -or $IocFileNameRx.IsMatch([IO.Path]::GetFileName($Image))) {
        return @('紅', 'w3wp 啟動的程式有攻擊特徵', $false)
    }
    $kind = Get-W3wpChildKind $Image $Cmd
    $name = [IO.Path]::GetFileName($Image).ToLowerInvariant()
    switch ($kind) {
        'dotnet-other' { return @('黃', 'w3wp 用 dotnet.exe 執行的程式不是 web.config（aspNetCore）設定的', $false) }
        'ancm' { $script:ChildStats.ancm++; return @('', '', $true) }
        'dotnet' { $script:ChildStats.dotnet++; return @('', '', $true) }
        'ancm-app' { $script:ChildStats.app++; return @('', '', $true) }
        'system' { return @('', '', $true) }
        'compiler' {
            if ($name -ne 'vbc.exe') { return @('', '', $true) }
            # NemesIIS 走網頁編譯，暫存的 .cmdline 在編譯資料夾裡；報表（RDLC）運算式的 .cmdline 在 TEMP
            if (-not $Cmd) { $script:ChildStats.nocmd++; return @('黃', 'w3wp 啟動 vbc.exe（沒有命令列，分不出是網頁編譯還是報表運算式）', $true) }
            if ($CompileDirsRx.IsMatch($Cmd)) { $script:ChildStats.page++; return @('黃', 'w3wp 編譯 VB 網頁（請對照同一時間的 IIS log）', $true) }
            # 只看得出寫法和報表運算式相符，看不出用途：不列在摘要，但在 CSV 留一列（可以對照時間）
            if ($RdlcCmdRx.IsMatch($Cmd)) { $script:ChildStats.other++; return @('', 'w3wp 啟動 vbc.exe，寫法和報表運算式（RDLC）相符', $true, $true) }
            return @('黃', 'w3wp 啟動 vbc.exe，命令列不是常見的網頁編譯或報表運算式', $false)
        }
    }
    if ($name.EndsWith('.exe') -and (Test-UnderWebRoot $Image)) {
        return @('黃', 'w3wp 啟動網站目錄裡的程式，但不是 web.config（aspNetCore）設定的', $false)
    }
    # Windows 資料夾裡的程式（cmd、powershell、whoami 等）、系統工具的複本、放在可疑位置的程式、看不出位置的：紅
    if ($Image -notmatch '(?i)^[a-z]:\\' -or $Image -match ('(?i)^' + [regex]::Escape($env:WINDIR.TrimEnd('\')) + '\\') -or
        $LolbinNames -contains $name -or $SuspiciousDirRx.IsMatch($Image)) {
        return @('紅', 'w3wp 啟動了其他程式', $false)
    }
    # 其他位置的程式（例如網站呼叫 Program Files 裡的轉檔工具）：黃
    return @('黃', 'w3wp 啟動了其他位置的程式（例如網站呼叫的外部工具：請確認是網站本來就會用的）', $false)
}
$any4688 = Get-WinEventSafe -Filter @{ LogName = 'Security'; Id = 4688; StartTime = $Since } -Max 1
if ($script:EventQueryFailed -or -not $logReadable['Security']) {
    Add-Coverage 'Security 4688（程序建立）：讀不到 Security 紀錄 → 看不到 w3wp 啟動過什麼程式'
} elseif (@($any4688).Count -eq 0) {
    Add-Coverage 'Security 4688（程序建立）：沒有紀錄（未開啟稽核）→ 看不到 w3wp 啟動過什麼程式，這部分要靠 EDR'
} else {
    # 期間內最早、最近各 2,000 筆 4688 裡 w3wp 的實際寫法（只用來補查詢條件，不判斷）：w3wp 啟動別的程式、
    # 和 w3wp 自己被啟動（集區回收時）的紀錄都看；同一台的 w3wp 寫法通常都一樣
    foreach ($oldest in $true, $false) {
        try {
            foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $Since } -MaxEvents 2000 -Oldest:$oldest -ErrorAction Stop)) {
                $ed = Get-EventData $e
                foreach ($pn in @([string]$ed['ParentProcessName'], [string]$ed['NewProcessName'])) {
                    if ($pn -match '(?i)\\w3wp\.exe$') { Add-W3Path $pn }
                }
            }
        } catch { }
    }
    $kids = Get-ChildEvents 'Security' 4688 'ParentProcessName' 'w3wp 子程序（4688）'
    $noCmd = 0
    foreach ($e in $kids) {
        $dd = Get-EventData $e
        $img = [string]$dd['NewProcessName']; $cmd = [string]$dd['CommandLine']
        if (-not $cmd) { $noCmd++ }
        $v = Get-ChildVerdict $img $cmd
        if (-not $v[0] -and -not $v[3]) { continue }
        $lv = $v[0]
        if ($lv -eq '黃' -and $v[2] -and $e.TimeCreated -lt $ExposureStart) { $lv = '' }   # 12/8 之前例行的只列在 CSV
        Add-EventRow $lv $v[1] $e ("$img $cmd")
    }
    $cs = $script:ChildStats
    Add-Coverage ("Security 4688：有紀錄。w3wp 啟動 vbc.exe：編譯 VB 網頁 {0} 次、報表運算式 {1} 次、沒有命令列 {2} 次；ASP.NET Core Module 找 dotnet.exe {3} 次、依 web.config 啟動網站程式 {4} 次（正常）" -f $cs.page, $cs.other, $cs.nocmd, $cs.ancm, ($cs.dotnet + $cs.app))
    if ($kids.Count -gt 0 -and $noCmd -eq $kids.Count) {
        Add-Coverage 'Security 4688 沒有記錄命令列（群組原則「在程序建立事件中包含命令列」沒開）：只看得到程式名稱'
    }
    Add-Coverage '只列 w3wp 直接啟動的程式；它們再啟動的程式（例如 cmd.exe 底下的 whoami.exe），請用 EDR 或依 07_事件紀錄.csv 的時間查 4688'
}

# Sysmon（有裝才有）：在來源端就只取父程序是 w3wp 的，不會被其他程序的大量紀錄擠掉
$sysmonKids = @()
if ($logReadable['Microsoft-Windows-Sysmon/Operational']) {
    # Sysmon 自己記的 w3wp 寫法也補進查詢條件（期間內最早、最近各 2,000 筆）
    foreach ($oldest in $true, $false) {
        try {
            foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $Since } -MaxEvents 2000 -Oldest:$oldest -ErrorAction Stop)) {
                $ed = Get-EventData $e
                foreach ($pn in @([string]$ed['ParentImage'], [string]$ed['Image'])) {
                    if ($pn -match '(?i)\\w3wp\.exe$') { Add-W3Path $pn }
                }
            }
        } catch { }
    }
    $sysmonKids = Get-ChildEvents 'Microsoft-Windows-Sysmon/Operational' 1 'ParentImage' 'w3wp 子程序（Sysmon）'
}
foreach ($e in $sysmonKids) {
    $dd = Get-EventData $e
    $img = [string]$dd['Image']; $cmd = [string]$dd['CommandLine']
    $v = Get-ChildVerdict $img $cmd
    if (-not $v[0] -and -not $v[3]) { continue }
    $lv = $v[0]
    if ($lv -eq '黃' -and $v[2] -and $e.TimeCreated -lt $ExposureStart) { $lv = '' }   # 12/8 之前例行的只列在 CSV
    Add-EventRow $lv ($v[1] + '（Sysmon）') $e ("$img $cmd")
}

# PowerShell：400 記下完整命令列（預設就有）
$ps400 = Get-WinEventSafe -Filter @{ LogName = 'Windows PowerShell'; Id = 400; StartTime = $Since } -Max 20000 -Label 'Windows PowerShell 400'
$encCount = @{}
foreach ($e in @($ps400)) {
    $detail = ''
    try { $detail = [string]$e.Properties[2].Value } catch { }
    $hostApp = ''
    if ($detail -match 'HostApplication=([^\r\n]*)') { $hostApp = $Matches[1] }
    # 主程式本身是 w3wp（不是命令列裡提到 w3wp，例如管理員下 Get-Process w3wp）
    if ($hostApp -match '(?i)^\s*"?([a-z]:\\[^"]*\\)?w3wp(\.exe)?"?(\s|$)') { Add-EventRow '紅' 'PowerShell 在 w3wp 裡執行' $e $hostApp; continue }
    # -EncodedCommand：先解開再判斷（監控、盤點工具常用這種寫法）
    $decoded = Get-DecodedCommand $hostApp
    if ($AttackCmdRx.IsMatch($hostApp + ' ' + $decoded)) { Add-EventRow '紅' '攻擊用的 PowerShell 命令列' $e ("$decoded  ⇐  $hostApp"); continue }
    if ($decoded) {
        if ($e.TimeCreated -ge $ExposureStart -and $SuspiciousCmdRx.IsMatch($decoded)) {
            Add-EventRow '黃' '值得看的 PowerShell 命令列（解開後）' $e ("$decoded  ⇐  $hostApp"); continue
        }
        $k = Format-Cell $decoded 70 -Secret; $encCount[$k] = 1 + [int]$encCount[$k]; continue
    }
    if ($e.TimeCreated -ge $ExposureStart -and $SuspiciousCmdRx.IsMatch($hostApp)) { Add-EventRow '黃' '值得看的 PowerShell 命令列' $e $hostApp }
}
if ($encCount.Count -gt 0) {
    # 只放進 CSV（帳密樣式已遮掉），摘要只寫數字
    $encRows = @($encCount.GetEnumerator() | Sort-Object Value -Descending | ForEach-Object { [pscustomobject]@{ Count = $_.Value; DecodedPrefix = $_.Key } })
    [void](Export-Rows $encRows '07b_PowerShell編碼指令.csv')
    Add-Coverage ("PowerShell -EncodedCommand：{0} 種、共 {1} 次，解開後沒有攻擊特徵（多半是監控或盤點工具；內容在 07b_PowerShell編碼指令.csv）" -f $encRows.Count, ($encRows | Measure-Object Count -Sum).Sum)
}
# 4104：Windows 會自動記下「看起來可疑」的腳本（等級 3，合法腳本也很多）；開了完整紀錄時其他腳本是等級 5。只挑攻擊專屬的內容
$ps4104 = Get-WinEventSafe -Filter @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; Level = 3, 5; StartTime = $Since } -Max 20000 -Label 'PowerShell 4104'
$selfBlocks = 0
# 本腳本自己的內容（裡面就有攻擊特徵的字樣）：只認內容——紀錄的腳本是本腳本的一段，才略過。
# 不去讀事件裡記的路徑：那可能是網路路徑，去讀會用系統管理員身分連到那台主機；路徑上現在的檔也不一定是當時執行的
$selfText = ''
try { $selfText = [System.IO.File]::ReadAllText($SelfPath) -replace "`r`n", "`n" } catch { }
foreach ($e in @($ps4104)) {
    $text = ''; $sbPath = ''
    try { $text = [string]$e.Properties[2].Value; $sbPath = [string]$e.Properties[4].Value } catch { }
    if (-not $AttackCmdRx.IsMatch($text)) { continue }
    $norm = $text -replace "`r`n", "`n"
    if ($selfText -and $norm.Length -ge 20 -and $selfText.Contains($norm)) { $selfBlocks++; continue }
    if ($sbPath -match '(?i)(^|\\)Find-NemesIISTraces\.ps1$') {
        Add-EventRow '黃' '名為 Find-NemesIISTraces.ps1、但內容和這次執行的不同（其他版本？請確認）' $e $text; continue
    }
    Add-EventRow '紅' '攻擊用的 PowerShell 腳本內容' $e $text
}
if ($selfBlocks -gt 0) { Add-Coverage ("PowerShell 4104：略過 {0} 筆來自 Find-NemesIISTraces.ps1（本腳本）的紀錄" -f $selfBlocks) }

# Defender（有用才有）
$def = Get-WinEventSafe -Filter @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1006, 1007, 1015, 1116, 1117, 5001, 5007, 5010, 5012; StartTime = $Since } -Label 'Defender 事件'
foreach ($e in @($def)) {
    $lvl = '紅'; $area = 'Defender 偵測'
    if ($e.Id -in 5001, 5010, 5012) { $area = 'Defender 防護被關閉' }
    if ($e.Id -eq 5007) {
        $area = 'Defender 設定變更'
        if ($e.Message -notmatch '(?i)Exclusions') { $lvl = '黃' } else { $area = 'Defender 排除清單被改' }
    }
    Add-EventRow $lvl $area $e $e.Message
}

# 排程紀錄（有開才有）
$ts = Get-WinEventSafe -Filter @{ LogName = 'Microsoft-Windows-TaskScheduler/Operational'; Id = 106, 140, 141; StartTime = $Since } -Label '工作排程器紀錄'
foreach ($e in @($ts)) {
    $tn = [string](Get-EventData $e)['TaskName']
    if ($tn -like '\Microsoft\*' -or $tn -like '\User_Feed_Synchronization-*') { continue }   # Windows 自己的排程
    Add-EventRow '黃' '排程登錄、修改或刪除' $e $e.Message
}

$er = @($evRows | Where-Object { $_.Level -eq '紅' })
$ey = @($evRows | Where-Object { $_.Level -eq '黃' })
foreach ($g in ($er | Group-Object Area)) { Add-Finding '紅' '事件紀錄' ('{0}：{1} 筆（最早 {2}）' -f $g.Name, $g.Count, (($g.Group | Sort-Object Time | Select-Object -First 1).Time)) '07_事件紀錄.csv' }
foreach ($g in ($ey | Group-Object Area)) { Add-Finding '黃' '事件紀錄' ('{0}：{1} 筆' -f $g.Name, $g.Count) '07_事件紀錄.csv' }
[void](Export-Rows ($evRows | Sort-Object Time) '07_事件紀錄.csv')


# =====================================================================
Write-Section '8. 持續性'
# =====================================================================
$perRows = New-Object System.Collections.Generic.List[object]
function Add-Per($Level, $Kind, $Name, $Detail, $When) {
    $perRows.Add([pscustomobject]@{ Level = $Level; Kind = $Kind; Name = (Format-Cell ([string]$Name) 300); Detail = (Format-Cell ([string]$Detail) 500 -Secret); When = (Format-Time $When) })
}

# 排程
try {
    foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) {
        $acts = @($t.Actions | ForEach-Object { ('{0} {1}' -f $_.Execute, $_.Arguments).Trim() }) -join ' ; '
        $reg = $null
        if ($t.Date) { try { $reg = [datetime]$t.Date } catch { } }
        $lvl = ''
        if ($AttackCmdRx.IsMatch($acts) -or $SuspiciousDirRx.IsMatch($acts)) { $lvl = '紅' }
        elseif ($SuspiciousCmdRx.IsMatch($acts) -or ($reg -and $reg -ge $ExposureStart)) { $lvl = '黃' }
        if ($lvl -or $t.TaskPath -notlike '\Microsoft\*') {
            Add-Per $lvl '排程' ($t.TaskPath + $t.TaskName) ("[{0}] {1} 執行身分 {2}" -f $t.State, $acts, $t.Principal.UserId) $reg
        }
    }
} catch { Add-Coverage ('排程讀不到：' + (Limit-Text $_.Exception.Message 80)) }
foreach ($f in @(Get-ChildItem "$env:WINDIR\System32\Tasks" -Recurse -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge $Since -and $_.FullName -notlike "$env:WINDIR\System32\Tasks\Microsoft\*" -and $_.Name -notlike 'User_Feed_Synchronization-*' })) {
    Add-Per '黃' '排程檔' $f.FullName '12/8 之後建立或修改的排程定義檔' $f.LastWriteTime
}

# 服務
foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) {
    $pn = [string]$s.PathName
    if (-not $pn) { continue }
    $exe = $pn
    if ($pn.StartsWith('"')) { $exe = $pn.Substring(1, [Math]::Max(0, $pn.IndexOf('"', 1) - 1)) }
    elseif ($pn -match '^(.+?\.exe)') { $exe = $Matches[1] }
    $lvl = ''; $note = ''
    if ($SuspiciousDirRx.IsMatch($pn) -or $AttackCmdRx.IsMatch($pn)) { $lvl = '紅' }
    elseif ($SuspiciousCmdRx.IsMatch($pn)) { $lvl = '黃' }
    # 執行檔在網路路徑上：不去讀（會用執行者的身分連到那台主機），列黃
    elseif (Test-RemotePath $exe) { $lvl = '黃'; $note = '；執行檔在網路路徑上，沒有去讀' }
    elseif ((Test-Path -LiteralPath $exe -ErrorAction SilentlyContinue) -and
            (Get-Item -LiteralPath $exe -Force -ErrorAction SilentlyContinue).CreationTime -ge $ExposureStart -and
            -not (Test-MicrosoftSigned $exe)) { $lvl = '黃' }
    if ($lvl) { Add-Per $lvl '服務' $s.Name ("{0}（{1}，{2}）{3}" -f $pn, $s.StartMode, $s.StartName, $note) $null }
}

# Run 機碼、啟動資料夾
$runKeys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce')
foreach ($hk in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
    $runKeys += ('Registry::{0}\Software\Microsoft\Windows\CurrentVersion\Run' -f $hk.Name)
    $runKeys += ('Registry::{0}\Software\Microsoft\Windows\CurrentVersion\RunOnce' -f $hk.Name)
}
foreach ($k in $runKeys) {
    $key = $null
    try { $key = Get-Item -LiteralPath $k -ErrorAction Stop } catch { continue }
    # 直接讀機碼裡的值：Get-ItemProperty 會加上 PSPath 之類的欄位，值的名稱剛好相同時會被蓋掉或略過
    foreach ($vn in @($key.GetValueNames())) {
        $raw = $null
        try { $raw = $key.GetValue($vn) } catch { }
        $val = (@($raw) | ForEach-Object { [string]$_ }) -join ' '
        $lvl = ''
        if ($SuspiciousDirRx.IsMatch($val) -or $AttackCmdRx.IsMatch($val)) { $lvl = '紅' }
        elseif ($SuspiciousCmdRx.IsMatch($val)) { $lvl = '黃' }
        Add-Per $lvl 'Run 機碼' ($k + '\' + $vn) $val $null
    }
}
$startDirs = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp") +
    @(Get-Item -Path "$env:SystemDrive\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
foreach ($sd in $startDirs) {
    foreach ($f in @(Get-ChildItem -LiteralPath $sd -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' })) {
        $lvl = ''
        if ($f.CreationTime -ge $ExposureStart) { $lvl = '黃' }
        Add-Per $lvl '啟動資料夾' $f.FullName '' $f.CreationTime
    }
}

# WMI 事件訂閱
foreach ($cls in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer') {
    foreach ($c in @(Get-CimInstance -Namespace 'root\subscription' -ClassName $cls -ErrorAction SilentlyContinue)) {
        $detail = [string]$c.CommandLineTemplate + [string]$c.ScriptText
        $lvl = '黃'
        if ($AttackCmdRx.IsMatch($detail) -or $SuspiciousDirRx.IsMatch($detail)) { $lvl = '紅' }
        Add-Per $lvl "WMI $cls" $c.Name $detail $null
    }
}

# 本機帳號、Administrators
try {
    foreach ($u in @(Get-LocalUser -ErrorAction Stop)) {
        $lvl = ''
        if ($u.PasswordLastSet -and $u.PasswordLastSet -ge $ExposureStart) { $lvl = '黃' }
        Add-Per $lvl '本機帳號' $u.Name ("啟用={0}，上次登入={1}，密碼設定於={2}" -f $u.Enabled, $u.LastLogon, $u.PasswordLastSet) $u.PasswordLastSet
    }
} catch { Add-Coverage '本機帳號讀不到（可能是網域控制站或沒有 LocalAccounts 模組）' }
try {
    # 用 SID 找內建的 Administrators 群組（群組名稱可能被改名或是其他語系）
    $admName = (New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
    $grp = [ADSI]("WinNT://$Computer/$admName,group")
    foreach ($m in @($grp.psbase.Invoke('Members'))) {
        $path = $m.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $m, $null)
        Add-Per '' 'Administrators 成員' ($path -replace '^WinNT://', '') '' $null
    }
} catch { Add-Coverage 'Administrators 成員讀不到' }

# SSH：能登入的金鑰與登入紀錄（攻擊者拿到最高權限後可能自己塞金鑰）
$sshKeyFiles = @("$env:ProgramData\ssh\administrators_authorized_keys")
foreach ($u in @(Get-ChildItem "$env:SystemDrive\Users\*\.ssh\authorized_keys" -Force -ErrorAction SilentlyContinue)) { $sshKeyFiles += $u.FullName }
$keyRx = [regex]::new('^(?<o>.*?)\s*(?<t>(ssh|ecdsa|sk)-\S+)\s+\S+\s*(?<c>.*)$')
foreach ($kf in $sshKeyFiles) {
    if (-not (Test-Path -LiteralPath $kf)) { continue }
    $kfi = Get-Item -LiteralPath $kf -Force
    $lvl = ''
    if ($kfi.LastWriteTime -ge $ExposureStart) { $lvl = '黃' }
    foreach ($ln in @(Get-Content -LiteralPath $kf -ErrorAction SilentlyContinue)) {
        $m = $keyRx.Match([string]$ln)
        if (-not $m.Success) { continue }
        Add-Per $lvl 'SSH 金鑰' $kf ('類型={0} 註解={1} 選項=[{2}]' -f $m.Groups['t'].Value, $m.Groups['c'].Value, $m.Groups['o'].Value) $kfi.LastWriteTime
    }
}
$sshCfg = "$env:ProgramData\ssh\sshd_config"
if (Test-Path -LiteralPath $sshCfg) {
    $pw = Select-String -LiteralPath $sshCfg -Pattern '^\s*PasswordAuthentication\s+(\S+)' | Select-Object -First 1
    $pwText = '沒設定（預設允許密碼登入）'
    if ($pw) { $pwText = $pw.Matches[0].Groups[1].Value }
    Add-Coverage "SSH 伺服器：有安裝；PasswordAuthentication = $pwText；能登入的金鑰列在 08_持續性.csv，每把都要認得是誰的"
    $sshEv = Get-WinEventSafe -Filter @{ LogName = 'OpenSSH/Operational'; StartTime = $Since } -Max 20000 -Label 'OpenSSH 登入紀錄'
    $okCount = 0; $failCount = 0
    foreach ($e in @($sshEv)) {
        $msg = [string]$e.Message
        if ($msg -match 'Accepted \S+ for (\S+) from (\S+)') {
            $okCount++
            $lvl = ''
            if (Test-IocIp $Matches[2]) { $lvl = '紅' }
            Add-Per $lvl 'SSH 登入成功' ('{0} 從 {1}' -f $Matches[1], $Matches[2]) $msg $e.TimeCreated
        } elseif ($msg -match 'Failed|Invalid user') { $failCount++ }
    }
    # sshd 也可能寫到檔案（sshd_config 設 SyslogFacility LOCAL0 時，在 ProgramData\ssh\logs）
    $sinceText = $Since.ToString('yyyy-MM-dd', $Inv)
    foreach ($lf in @(Get-ChildItem -LiteralPath "$env:ProgramData\ssh\logs" -Filter '*.log' -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since })) {
        $sr = $null
        try {
            $sr = New-Object System.IO.StreamReader((Open-SharedStream $lf.FullName), [System.Text.Encoding]::UTF8, $true)
            while ($null -ne ($line = $sr.ReadLine())) {
                $dm = [regex]::Match($line, '(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})')
                if (-not $dm.Success -or $dm.Groups[1].Value -lt $sinceText) { continue }
                if ($line -match 'Accepted \S+ for (\S+) from (\S+)') {
                    $okCount++
                    $lvl = ''
                    if (Test-IocIp $Matches[2]) { $lvl = '紅' }
                    Add-Per $lvl 'SSH 登入成功' ('{0} 從 {1}' -f $Matches[1], $Matches[2]) $line ('{0} {1}' -f $dm.Groups[1].Value, $dm.Groups[2].Value)
                } elseif ($line -match 'Failed password|Invalid user') { $failCount++ }
            }
            Add-Coverage ("SSH 紀錄檔：{0}" -f $lf.FullName)
        } catch { Add-Coverage ("SSH 紀錄檔讀不到：{0}" -f $lf.FullName) }
        finally { if ($sr) { $sr.Dispose() } }
    }
    Add-Coverage ("SSH 登入：成功 {0} 次（明細在 08_持續性.csv，陌生的帳號或來源請判讀）、失敗 {1} 次" -f $okCount, $failCount)
    if ($failCount -ge 20) { Add-Finding '黃' '持續性' ("SSH 登入失敗 {0} 次：可能有人在猜密碼" -f $failCount) '08_持續性.csv' }
}

# Defender 狀態與排除清單
try {
    $st = Get-MpComputerStatus -ErrorAction Stop
    Add-Coverage ("Defender：防毒={0}，即時防護={1}，病毒碼更新={2}（False 通常表示用的是其他廠牌的防毒：請在該產品的主控台查偵測紀錄）" -f $st.AntivirusEnabled, $st.RealTimeProtectionEnabled, $st.AntivirusSignatureLastUpdated)
} catch { Add-Coverage 'Defender 狀態讀不到（可能使用其他廠牌的防毒：請在該產品的主控台查偵測紀錄）' }
try {
    $pref = Get-MpPreference -ErrorAction Stop
    foreach ($x in @($pref.ExclusionPath) + @($pref.ExclusionProcess) + @($pref.ExclusionExtension)) {
        if (-not $x) { continue }
        $lvl = ''
        if ($x -match '(?i)^[a-z]:\\?$|\\temp\b|\\programdata\\?$|\\users\\public|powershell|cmd\.exe|w3wp') { $lvl = '黃' }
        Add-Per $lvl 'Defender 排除' $x '' $null
    }
    foreach ($t in @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -ge $Since })) {
        Add-Per '紅' 'Defender 偵測' ($t.Resources -join ' ; ') ("ThreatID {0}" -f $t.ThreatID) $t.InitialDetectionTime
    }
} catch { Add-Coverage 'Defender 排除清單與偵測紀錄讀不到' }

foreach ($g in (@($perRows | Where-Object { $_.Level -eq '紅' }) | Group-Object Kind)) { Add-Finding '紅' '持續性' ('{0}：{1} 項' -f $g.Name, $g.Count) '08_持續性.csv' }
foreach ($g in (@($perRows | Where-Object { $_.Level -eq '黃' }) | Group-Object Kind)) { Add-Finding '黃' '持續性' ('{0}：{1} 項' -f $g.Name, $g.Count) '08_持續性.csv' }
[void](Export-Rows $perRows '08_持續性.csv')

# =====================================================================
Write-Section '9. 現況'
# =====================================================================
$procs = @()
try { $procs = @(Get-CimInstance Win32_Process -ErrorAction Stop) } catch {
    Add-Coverage ('執行中的程序讀不到（{0}）：現況的程序檢查沒有做' -f (Limit-Text $_.Exception.Message 80))
    Add-Finding '黃' '資料不完整' '執行中的程序讀不到：現況的程序檢查沒有做（見「資料範圍與缺口」）' ''
}
$byPid = @{}
foreach ($p in $procs) { $byPid[[int]$p.ProcessId] = $p }
# 本腳本自己和它的上層程序（例如啟動它的主控台）不列入判斷。
# 程序 ID 會被重複使用：「上層」比自己晚啟動，就不是真的上層（原來的上層已經結束），停在那裡
$selfTree = @{}
$cur = [int]$PID
for ($i = 0; $i -lt 10 -and $byPid.ContainsKey($cur) -and -not $selfTree.ContainsKey($cur); $i++) {
    $selfTree[$cur] = $true
    $me = $byPid[$cur]; $up = [int]$me.ParentProcessId
    if (-not $byPid.ContainsKey($up)) { break }
    $par = $byPid[$up]
    if (-not $par.CreationDate -or -not $me.CreationDate -or $par.CreationDate -gt $me.CreationDate) { break }
    $cur = $up
}
$procRows = New-Object System.Collections.Generic.List[object]
foreach ($p in $procs) {
    $parent = $byPid[[int]$p.ParentProcessId]
    # 程序 ID 會被重複使用：「上層」比自己晚啟動，就不是真的上層（原來的上層已經結束）
    if ($parent -and $parent.CreationDate -and $p.CreationDate -and $parent.CreationDate -gt $p.CreationDate) { $parent = $null }
    $parentName = ''
    if ($parent) { $parentName = $parent.Name }
    $path = [string]$p.ExecutablePath; $cmd = [string]$p.CommandLine
    $lvl = ''; $why = ''
    if ($selfTree.ContainsKey([int]$p.ProcessId)) {
        # 本腳本和啟動它的程序：列在清單裡，但不判斷
        $procRows.Add([pscustomobject]@{
            Level = ''; Reason = '本腳本與啟動它的程序（不判斷）'; Name = (Format-Cell ([string]$p.Name) 200); ProcessId = $p.ProcessId; Parent = $parentName; ParentId = $p.ParentProcessId
            Started = (Format-Time $p.CreationDate); Path = (Format-Cell $path 500); CommandLine = (Format-Cell $cmd 500 -Secret)
        })
        continue
    }
    $nm = ([string]$p.Name).ToLowerInvariant()
    $dec = Get-DecodedCommand $cmd
    # web.config（aspNetCore）設定的 ASP.NET Core 網站程式：放在 inetpub 底下也是正常的
    $isApp = [bool]($path -and (Test-AncmLaunch $path $cmd))
    # 先看攻擊特徵（紅），再看 w3wp 的子程序，最後才是較弱的規則
    if ($IocFileNameRx.IsMatch($nm)) { $lvl = '紅'; $why = '名稱符合已知攻擊工具' }
    elseif ($AttackCmdRx.IsMatch($cmd + ' ' + $dec)) { $lvl = '紅'; $why = '命令列有攻擊專屬內容' }
    elseif ($parentName -ieq 'w3wp.exe') {
        if (-not $path) { $lvl = '黃'; $why = 'w3wp 底下正在跑的程式（讀不到路徑，請確認）' }
        else {
            $v = Get-ChildVerdict $path $cmd
            if ($v[0]) { $lvl = $v[0]; $why = $v[1] + '（目前正在執行）' }
        }
    }
    if ($lvl) { }
    elseif ($path -and $SystemBinaryNames -contains $nm -and $path -notmatch '(?i)\\Windows\\(System32|SysWOW64|WinSxS)\\|\\Windows\\explorer\.exe$') { $lvl = '紅'; $why = '系統程式的名字，但不在系統資料夾' }
    elseif ($path -and -not $isApp -and $SuspiciousDirRx.IsMatch($path)) { $lvl = '黃'; $why = '從不尋常的位置執行' }
    elseif ($dec -and $SuspiciousCmdRx.IsMatch($dec)) { $lvl = '黃'; $why = '命令列值得看（解開後）' }
    elseif (-not $dec -and $SuspiciousCmdRx.IsMatch($cmd)) { $lvl = '黃'; $why = '命令列值得看' }
    $procRows.Add([pscustomobject]@{
        Level = $lvl; Reason = $why; Name = (Format-Cell ([string]$p.Name) 200); ProcessId = $p.ProcessId; Parent = $parentName; ParentId = $p.ParentProcessId
        Started = (Format-Time $p.CreationDate); Path = (Format-Cell $path 500); CommandLine = (Format-Cell $cmd 500 -Secret)
    })
}
foreach ($x in @($procRows | Where-Object { $_.Level -eq '紅' })) { Add-Finding '紅' '現況' ('{0}：{1}（PID {2}）{3}' -f $x.Reason, $x.Name, $x.ProcessId, $x.Path) '09_程序.csv' }
$py = @($procRows | Where-Object { $_.Level -eq '黃' }).Count
if ($py -gt 0) { Add-Finding '黃' '現況' ("{0} 個執行中的程式要判讀（從不尋常的位置執行、命令列值得看，或在 w3wp 底下）" -f $py) '09_程序.csv' }
[void](Export-Rows ($procRows | Sort-Object Level -Descending) '09_程序.csv')

$netRows = New-Object System.Collections.Generic.List[object]
try {
    foreach ($c in @(Get-NetTCPConnection -ErrorAction Stop | Where-Object { $_.State -in 'Established', 'SynSent', 'Listen' })) {
        $pp = $byPid[[int]$c.OwningProcess]
        $pname = ''; $ppath = ''; $pcmd = ''
        # 程序清單是稍早拿的：連線比那個程序還早建立，表示原來的程序已經結束、ID 給了別的程式
        if ($pp -and $c.CreationTime -and $pp.CreationDate -and $c.CreationTime -lt $pp.CreationDate.AddSeconds(-2)) { $pp = $null; $pname = '（無法確定是哪個程序）' }
        if ($pp) { $pname = $pp.Name; $ppath = [string]$pp.ExecutablePath; $pcmd = [string]$pp.CommandLine }
        $lvl = ''; $why = ''
        if (Test-IocIp $c.RemoteAddress) { $lvl = '紅'; $why = '連到已知攻擊 IP' }
        elseif ($c.State -eq 'Listen' -and $ppath -and $SuspiciousDirRx.IsMatch($ppath)) {
            # ASP.NET Core（out-of-process）網站的程式會在本機聽通訊埠
            if (Test-AncmLaunch $ppath $pcmd) { }
            elseif (Test-UnderWebRoot $ppath) { $lvl = '黃'; $why = '網站目錄裡的程式在聽通訊埠（不是 web.config 設定的 ASP.NET Core 程式，請確認）' }
            else { $lvl = '紅'; $why = '從不尋常位置執行的程式在聽通訊埠' }
        }
        elseif ($c.State -ne 'Listen' -and $IocPorts -contains [int]$c.RemotePort) { $lvl = '黃'; $why = '連到攻擊常用的通訊埠（單憑通訊埠不能判斷，請看是連到哪裡）' }
        if (-not $lvl -and $pname -ine 'w3wp.exe') { continue }
        $netRows.Add([pscustomobject]@{
            Level = $lvl; Reason = $why; Process = $pname; ProcessId = $c.OwningProcess; State = $c.State
            Local = ('{0}:{1}' -f $c.LocalAddress, $c.LocalPort); Remote = ('{0}:{1}' -f $c.RemoteAddress, $c.RemotePort)
        })
    }
} catch { Add-Coverage '連線狀態讀不到' }
foreach ($x in @($netRows | Where-Object { $_.Level -eq '紅' })) { Add-Finding '紅' '現況' ('{0}：{1} → {2}' -f $x.Reason, $x.Process, $x.Remote) '09_連線.csv' }
$ny = @($netRows | Where-Object { $_.Level -eq '黃' }).Count
if ($ny -gt 0) { Add-Finding '黃' '現況' ("{0} 條連線要判讀（連到攻擊常用的通訊埠，或網站目錄裡的程式在聽通訊埠）" -f $ny) '09_連線.csv' }
[void](Export-Rows $netRows '09_連線.csv')
Add-Coverage '09_連線.csv 列出 w3wp 目前的連線：連到資料庫、單一登入或網站本來就會呼叫的後端服務是正常的，其他的請判讀'

try {
    foreach ($d in @(Get-DnsClientCache -ErrorAction Stop)) {
        if ($IocDomainRx.IsMatch($d.Entry)) { Add-Finding '紅' '現況' ("DNS 快取有已知攻擊網域：{0}" -f $d.Entry) '' }
        elseif ($TunnelDomainRx.IsMatch($d.Entry)) { Add-Finding '黃' '現況' ("DNS 快取有常被濫用的轉址網域：{0}" -f $d.Entry) '' }
    }
} catch { Add-Coverage ('DNS 快取讀不到（{0}）：沒有比對已知攻擊網域' -f (Limit-Text $_.Exception.Message 80)) }

# =====================================================================
Write-Section '證據複製'
# =====================================================================
if ($CollectEvidence) {
    $evDir = Join-Path $OutputDir 'evidence'
    $manifest = New-Object System.Collections.Generic.List[object]
    $list = New-Object System.Collections.Generic.List[object]
    $total = 0L; $skipBig = 0; $goneN = 0; $srcFailN = 0; $failN = 0
    foreach ($p in @($EvidenceFiles | Select-Object -Unique)) {
        $fi = $null; $srcErr = ''
        try { $fi = Get-Item -LiteralPath $p -Force -ErrorAction Stop }
        catch [System.Management.Automation.ItemNotFoundException] { }
        catch { $srcErr = Limit-Text $_.Exception.Message 100 }
        if (-not $fi -and $srcErr) {
            # 讀不到（權限、網路等）不等於不存在
            $srcFailN++
            $manifest.Add([pscustomobject]@{ Source = $p; Copy = ''; Result = ('讀不到來源，沒有複製（{0}）' -f $srcErr); CopySHA256 = ''; SourceSize = ''; SourceModified = '' })
            continue
        }
        if (-not $fi) {
            # 偵測之後才被刪除或改名（例如 ASP.NET 自己清掉的編譯產物）：雜湊在 05、06 的 CSV
            $goneN++
            $manifest.Add([pscustomobject]@{ Source = $p; Copy = ''; Result = '來源已不存在（偵測之後被刪除或改名）'; CopySHA256 = ''; SourceSize = ''; SourceModified = '' })
            continue
        }
        if ($fi.Length -gt 100MB -and $p -notmatch '(?i)\.log$') {
            $skipBig++
            $manifest.Add([pscustomobject]@{ Source = $p; Copy = ''; Result = '沒有複製（超過 100 MB 的非 log 檔）'; CopySHA256 = ''; SourceSize = $fi.Length; SourceModified = (Format-Time $fi.LastWriteTime) })
            continue
        }
        $list.Add($fi); $total += $fi.Length
    }
    if ($skipBig -gt 0) { Add-Coverage ("證據複製：{0} 個超過 100 MB 的非 log 檔沒有複製（雜湊在 05、06 的 CSV）" -f $skipBig) }
    if ($goneN -gt 0) { Add-Coverage ("證據複製：{0} 個檔在偵測之後就不見了（多半是 ASP.NET 自己清掉的編譯產物；雜湊在 05、06 的 CSV）" -f $goneN) }
    if ($srcFailN -gt 0) { Add-Coverage ("證據複製：{0} 個檔讀不到來源，沒有複製（原因在 10_證據清單.csv）" -f $srcFailN) }
    # 剩餘空間：本機磁碟才查得到；網路路徑查不到，照樣複製
    $free = $null
    try {
        $root = [System.IO.Path]::GetPathRoot($OutputDir)
        if ($root -and -not $root.StartsWith('\\')) { $free = (New-Object System.IO.DriveInfo($root)).AvailableFreeSpace }
    } catch { }
    if ($null -eq $free) { Add-Coverage '證據複製：查不到結果資料夾所在位置的剩餘空間（網路路徑？），照樣複製' }
    if ($null -ne $free -and $free -lt ($total * 2)) {
        Add-Coverage ("證據沒有複製：要 {0:N0} MB，剩 {1:N0} MB。請用 -OutputDir 指到空間夠的磁碟" -f ($total / 1MB), ($free / 1MB))
        Add-Finding '黃' '資料不完整' '證據沒有複製：磁碟空間不夠（見「資料範圍與缺口」）' ''
        foreach ($fi in $list) {
            $manifest.Add([pscustomobject]@{ Source = $fi.FullName; Copy = ''; Result = '沒有複製（磁碟空間不夠）'; CopySHA256 = ''; SourceSize = $fi.Length; SourceModified = (Format-Time $fi.LastWriteTime) })
        }
    } else {
        $okN = 0; $failN = 0; $n = 0
        foreach ($fi in $list) {
            # 複本放成 evidence\0001_檔名（照原路徑一層層建資料夾，路徑會超過 Windows 的長度上限）；來源路徑記在清單裡
            $n++
            $copyName = '{0:D4}_{1}' -f $n, $fi.Name
            $h = Copy-Evidence $fi.FullName (Join-Path $evDir $copyName)
            $result = '失敗'
            # 雜湊算不出來的不算成功（Get-SharedHash 失敗時回傳的是說明文字，不是雜湊）
            if ($h -match '^[0-9A-F]{64}$') { $okN++; $result = '成功' }
            elseif ($h) { $failN++; $result = '已複製，但算不出複本的雜湊'; $h = '' }
            else { $failN++ }
            # 複本路徑只在複本確實存在時填（失敗時不完整的檔已刪掉）
            $copyRel = ''
            if ($result -ne '失敗') { $copyRel = 'evidence\' + $copyName }
            $manifest.Add([pscustomobject]@{
                Source = $fi.FullName; Copy = $copyRel; Result = $result; CopySHA256 = $h
                SourceSize = $fi.Length; SourceModified = (Format-Time $fi.LastWriteTime)
            })
        }
        Add-Coverage ("證據複製：{0} 個檔（{1:N0} MB）到 {2}；失敗 {3} 個（逐檔的來源、結果與複本雜湊在 10_證據清單.csv；log 複製時可能還在寫，和原檔的雜湊不同是正常的）" -f $okN, ($total / 1MB), $evDir, $failN)
        if (($failN + $srcFailN) -gt 0) { Add-Finding '黃' '資料不完整' ("證據有 {0} 個檔沒有複製成功（見 10_證據清單.csv）" -f ($failN + $srcFailN)) '10_證據清單.csv' }
    }
    [void](Export-Rows $manifest '10_證據清單.csv')
}

# =====================================================================
Write-Section '摘要'
# =====================================================================
# 結果檔寫不進去（磁碟滿、權限）：結果不完整
if ($WriteErrors.Count -gt 0) {
    Add-Finding '黃' '資料不完整' ('有 {0} 個結果檔寫不進去：{1}' -f $WriteErrors.Count, (Limit-Text ($WriteErrors -join '、') 300)) ''
}
$red = @($Findings | Where-Object { $_.Level -eq '紅' })
$yel = @($Findings | Where-Object { $_.Level -eq '黃' })
$pat = @($Findings | Where-Object { $_.Level -eq '修補' })
function Format-Finding($x) { if ($x.Where) { '[{0}] {1}  → {2}' -f $x.Area, $x.Text, $x.Where } else { '[{0}] {1}' -f $x.Area, $x.Text } }
$out = New-Object System.Collections.Generic.List[string]
$out.Add("NemesIIS（CVE-2026-142748）與 CVE-2026-105519 檢查  版本 $ScriptVersion")
$out.Add(("主機：{0}    執行時間：{1}～{2}    檢查起點：{3}" -f $Computer, $RunStart.ToString('yyyy-MM-dd HH:mm', $Inv), (Get-Date).ToString('HH:mm', $Inv), $Since.ToString('yyyy-MM-dd', $Inv)))
$who = '系統管理員'
if (-not $isAdmin) { $who = '一般使用者（結果不完整，僅供測試）' }
$out.Add("執行身分：$who")
$out.Add('')
# 修補和入侵跡象分開講：沒補好是「還會被打」，不等於「已經被打」。沒有驗證到的不說「沒問題」
if ($pat.Count -gt 0) {
    $out.Add('修補：有問題（這是「還會被打」，不等於「已經被打」）')
    foreach ($x in $pat) { $out.Add('  - ' + $x.Text) }
    foreach ($u in $PatchUnknown) { $out.Add('  - 另外無法確認：' + $u) }
    $out.Add('  → 盡快修補並重開機。重開機前先加 -CollectEvidence 跑一次這支腳本保全證據；下面入侵跡象有紅色時，先通報再處理。')
} elseif ($PatchUnknown.Count -gt 0) {
    $out.Add('修補：無法完全確認（細節見 01_修補狀態.txt）')
    foreach ($u in $PatchUnknown) { $out.Add('  - ' + $u) }
    $out.Add('  → 對照 MSRC 的 CVE-2026-142748、CVE-2026-105519 頁面確認；確認不了就當作沒補好：修補並重開機。')
} else {
    $t = '修補：已確認（System.Web.dll 都不低於修好的版本、作業系統 build 不低於 CVE-2026-105519 修好的版本、沒有等待重開機'
    if ($w3.Count -gt 0) { $t += '、執行中的 w3wp 都是更新後才啟動' }
    $t += '；細節見 01_修補狀態.txt）'
    $out.Add($t)
    if ($NoRebootSinceInstall) { $out.Add('  （裝好更新之後還沒重開機：已用 w3wp 的啟動時間確認；保險起見請排重開機）') }
}
if (-not $HasIis) { $out.Add('  （這台沒有 IIS：NemesIIS、CVE-2026-105519 都打不進來，修補狀態僅供參考）') }
# CVE-2026-105519 的前提：讓人知道這台有哪些應用程式在範圍內
if ($HasIis) {
    # 看的是設定，不是修補：修補之後清單照樣列出
    $pre = 'CVE-2026-105519 的前提（Forms 驗證＋web.config 擋沒登入的人；看的是設定，修補之後也會列出）'
    $uncertain = @($ExposedApps | Where-Object { $_.Incomplete }).Count
    if (-not $iis -or $siteRows.Count -eq 0) {
        $out.Add(('{0}：讀不到 IIS 的站台設定，無法判斷' -f $pre))
    } elseif ($ExposedApps.Count -gt 0) {
        $names = @($ExposedApps | ForEach-Object { if ($_.AppPath -eq '/') { $_.Site } else { $_.Site + $_.AppPath } }) -join '、'
        $t2 = '{0}：{1} 個應用程式符合：{2}（見 02_Forms驗證.csv）' -f $pre, $ExposedApps.Count, (Limit-Text $names 300)
        if ($uncertain -gt 0) { $t2 += '；其中 {0} 個的設定沒有讀完整，實際可能不同' -f $uncertain }
        if ($UnsureApps.Count -gt 0) { $t2 += '；另有 {0} 個應用程式的設定沒有讀完整，無法確認' -f $UnsureApps.Count }
        $out.Add($t2)
    } elseif ($UnsureApps.Count -gt 0) {
        $out.Add(('{0}：沒有確認符合的應用程式，但 {1} 個應用程式的設定沒有讀完整，無法確認（見 02_Forms驗證.csv）' -f $pre, $UnsureApps.Count))
    } else {
        $out.Add(('{0}：沒有應用程式符合。仍請修補：只靠程式檢查登入的，Microsoft 沒說一定沒事' -f $pre))
    }
}
$out.Add('')
$out.Add(("入侵跡象：紅 {0} 項、黃 {1} 項" -f $red.Count, $yel.Count))
if ($red.Count -gt 0) {
    $out.Add('→ 有強烈跡象：立刻通報資安窗口（公務機關知悉資安事件後 1 小時內要通報）。')
    $out.Add('  不要刪檔、不要清 Temporary ASP.NET Files、不要重開機或回收集區；保留這個資料夾。')
} elseif ($yel.Count -gt 0) {
    $out.Add('→ 沒有強烈跡象，有需要判讀的項目：逐項看（多數可能是佈署或正常維運），判讀不了的交給資安窗口。')
} else {
    $out.Add('→ 在下列資料範圍內沒找到跡象。這不等於沒被入侵：請 EDR／MxDR 另外查 w3wp 啟動過的程式。')
}
$out.Add('')
$out.Add('== 紅（強烈跡象）==')
if ($red.Count -eq 0) { $out.Add('（無）') }
foreach ($x in $red) { $out.Add((Format-Finding $x)) }
$out.Add('')
$out.Add('== 黃（需人工判讀）==')
if ($yel.Count -eq 0) { $out.Add('（無）') }
foreach ($x in $yel) { $out.Add((Format-Finding $x)) }
$out.Add('')
$out.Add('== 資料範圍與缺口 ==')
foreach ($c in $Coverage) { $out.Add('- ' + $c) }
$out.Add('')
$out.Add('== 輸出檔 ==')
foreach ($f in @(Get-ChildItem -LiteralPath $OutputDir -File -ErrorAction SilentlyContinue | Sort-Object Name)) { $out.Add('- ' + $f.Name) }
$out.Add('')
$out.Add('註：NemesIIS 修好的版本號來自第三方整理（nemesiis.org），以 MSRC 的 CVE-2026-142748 頁面為準；CVE-2026-105519 修好的 build 來自 Microsoft 的 KB 頁面（2026-12-11 核對）。')
$out.Add('註：這個資料夾可能含內部 IP、帳號名稱與指令內容，請當作機敏資料保管，不要上傳到外部服務。匯出時已遮掉看起來像帳密的值，但遮不到的寫法一定有；evidence 裡的 log 是原始內容，沒有遮。')
$summaryOk = Write-TextFile $out '00_摘要.txt'

Write-Host ''
foreach ($l in $out) {
    $color = 'Gray'
    if ($l -like '入侵跡象*' -and $red.Count -gt 0) { $color = 'Red' }
    if ($l -like '修補：有問題*' -or $l -like '修補：無法完全確認*') { $color = 'Yellow' }
    Write-Host $l -ForegroundColor $color
}
Write-Host ''
# 摘要寫進檔案之後才說「完成」
if (-not $summaryOk) {
    Write-Host ('摘要寫不進結果資料夾（{0}）：上面就是這次的摘要，請另外存下來；結果不完整。' -f ($WriteErrors -join '、')) -ForegroundColor Red
    exit 3
}
Write-Host ('結果在：' + $OutputDir) -ForegroundColor Green

if ($red.Count -gt 0) { exit 2 }
if ($yel.Count -gt 0 -or $pat.Count -gt 0 -or $PatchUnknown.Count -gt 0) { exit 1 }
exit 0
