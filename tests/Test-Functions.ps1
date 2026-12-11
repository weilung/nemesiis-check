<#
.SYNOPSIS
  單獨測試 Find-NemesIISTraces.ps1 裡 CVE-2026-105519 的判斷（不跑掃描）。

.DESCRIPTION
  從腳本取出函式定義來測：修補判定（作業系統 build）、web.config 的存取規則與驗證方式、
  「沒登入卻打開要登入的頁面」的判斷。設定檔放在暫存資料夾（測完刪掉）。
  不需要 IIS，也不需要系統管理員；Invoke-Tests.ps1 也會呼叫這支。
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-Functions.ps1
  結束碼 0＝全部通過，1＝有失敗。
#>
$ErrorActionPreference = 'Continue'
$target = Join-Path (Split-Path $PSScriptRoot -Parent) 'Find-NemesIISTraces.ps1'
$errs = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($target, [ref]$null, [ref]$errs)
if ($errs.Count -gt 0) { Write-Host ('腳本有 {0} 個語法錯誤' -f $errs.Count) -ForegroundColor Red; exit 1 }

# 只取需要的函式與常數，不執行腳本本身
$wantFn = @('Limit-Text', 'Open-SharedStream', 'Read-XmlSafe', 'Test-RemotePath', 'Resolve-SafeChild', 'Get-CfgSourcePath', 'Resolve-CfgNode',
    'Join-Url', 'Get-SegCount', 'Test-UrlUnder', 'Get-PathState', 'Format-PhysPath', 'New-DefDocState', 'Update-DefDocs', 'Split-List',
    'Get-AspRules', 'Get-IisRules', 'Test-RuleAnon', 'Get-RuleKey', 'Format-Rules', 'Add-CfgLevels', 'Test-LevelFor', 'Find-App', 'Get-LoginRel',
    'Resolve-AppAuth', 'Get-AspDecision', 'Get-IisDecision', 'Get-AnonAccess', 'Test-AppExposed', 'Get-ExposureText', 'Find-WebConfigs',
    'New-SiteCtx', 'Get-NormStem', 'Get-DirTarget', 'Test-DynamicPath', 'Get-AnonVerdict', 'Get-Patch105519')
$wantVar = @('Fix105519', 'Hotpatch105519', 'MaxSubCfg', 'MaxCfgDepth', 'MaxCfgDirs', 'DynExtRx', 'StaticTailRx', 'IisDefaultDocs')
$found = @{}
foreach ($f in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
    if ($wantFn -contains $f.Name) { . ([scriptblock]::Create($f.Extent.Text)); $found[$f.Name] = $true }
}
foreach ($a in $ast.EndBlock.Statements) {
    if ($a -is [System.Management.Automation.Language.AssignmentStatementAst]) {
        $name = $a.Left.Extent.Text.TrimStart('$')
        if ($wantVar -contains $name) { . ([scriptblock]::Create($a.Extent.Text)); $found[$name] = $true }
    }
}
$CfgProblems = New-Object System.Collections.Generic.List[string]
$iis = $null
$script:LevelOrder = 0

$script:fail = 0
function Assert-That($Condition, [string]$Name) {
    if ($Condition -is [bool] -and $Condition) { Write-Host ('通過  ' + $Name) -ForegroundColor Green }
    else { Write-Host ('失敗  ' + $Name) -ForegroundColor Red; $script:fail++ }
}
$missing = @(@($wantFn + $wantVar) | Where-Object { -not $found.ContainsKey($_) })
Assert-That ($missing.Count -eq 0) ('腳本裡找得到要測的函式與常數（缺：{0}）' -f ($missing -join '、'))
if ($missing.Count -gt 0) { exit 1 }

# ---- 1. 修補判定（作業系統 build）----
$r = Get-Patch105519 17763 9625 'Server' $false
Assert-That ($r.State -eq 'ok' -and $r.Kb -eq 'KB5143582') 'Server 2019：build 17763.9625 算已修補'
$r = Get-Patch105519 17763 9624 'Server' $false
Assert-That ($r.State -eq 'old' -and $r.Fixed -eq '17763.9625') 'Server 2019：build 17763.9624 算還沒修補'
$r = Get-Patch105519 17763 -1 'Server' $false
Assert-That ($r.State -eq 'unknown') '讀不到 UBR：無法確認（不是「還沒修補」）'
$r = Get-Patch105519 14393 9784 'Server' $false
Assert-That ($r.State -eq 'ok' -and $r.Kb -eq 'KB5143581') 'Server 2016：build 14393.9784 算已修補'
$r = Get-Patch105519 20348 6018 'Server Core' $false
Assert-That ($r.State -eq 'old' -and $r.Kb -eq 'KB5143584') 'Server 2022（Server Core）：build 20348.6018 算還沒修補'
$r = Get-Patch105519 26100 34034 'Server' $false
Assert-That ($r.State -eq 'ok' -and $r.Kb -eq 'KB5143580') 'Server 2025：build 26100.34034 算已修補'
$r = Get-Patch105519 26100 33922 'Server' $true
Assert-That ($r.State -eq 'hotpatch' -and $r.Kb -eq 'KB5143588') 'Server 2025 Azure Edition：裝了 hotpatch 算已修補'
$r = Get-Patch105519 26100 33922 'Server' $false
Assert-That ($r.State -eq 'old') 'Server 2025：版號低、又沒有 hotpatch，算還沒修補'
$r = Get-Patch105519 26100 33922 'Server' $null
Assert-That ($r.State -eq 'unknown') 'Server 2025：查不到已安裝的更新清單時無法確認（不是「沒有 hotpatch」）'
$r = Get-Patch105519 26100 10251 'Client' $false
Assert-That ($r.State -eq 'unknown') 'Windows 11 24H2（也是 26100）：不在對照表裡'
$r = Get-Patch105519 9600 0 'Server' $false
Assert-That ($r.State -eq 'nofix') 'Server 2012 R2：Microsoft 的清單裡沒有'
$r = Get-Patch105519 26200 1000 'Client' $false
Assert-That ($r.State -eq 'unknown') '對照表以外的版本：無法確認'

# ---- 2. 路徑的等價寫法、動態頁面 ----
$n = Get-NormStem '/App/P3045.aspx'
Assert-That ($n.Path -eq 'app/p3045.aspx' -and $n.Marks.Count -eq 0 -and -not $n.IsDir) '一般路徑：只轉小寫，沒有標記'
$n = Get-NormStem '/App/P3045.aspx.'
Assert-That ($n.Path -eq 'app/p3045.aspx' -and $n.Marks -contains '結尾的點或空白') '結尾的點：拿掉並標記'
$n = Get-NormStem '/App/P3045.aspx+'
Assert-That ($n.Path -eq 'app/p3045.aspx' -and $n.Marks -contains '結尾的點或空白') '結尾的空白（log 記成 +）：拿掉並標記'
$n = Get-NormStem '/Staff+Tools/x.aspx'
Assert-That ($n.Path -eq 'staff tools/x.aspx' -and $n.Marks.Count -eq 0) '路徑中間的 +：換回空白（和設定檔的寫法一致）'
$n = Get-NormStem '/App/P3045.aspx::$DATA'
Assert-That ($n.Path -eq 'app/p3045.aspx' -and $n.Marks -contains '::$DATA') '::$DATA：拿掉並標記'
$n = Get-NormStem '/App//P3045.aspx'
Assert-That ($n.Path -eq 'app/p3045.aspx' -and $n.Marks -contains '連續斜線') '連續斜線：合併並標記'
$n = Get-NormStem '/App\P3045.aspx'
Assert-That ($n.Path -eq 'app/p3045.aspx' -and $n.Marks -contains '反斜線') '反斜線：換成斜線並標記'
$n = Get-NormStem '/APP~1/P3045.aspx'
Assert-That ($n.Marks -contains '8.3 短檔名（~1）') '8.3 短檔名：標記'
$n = Get-NormStem '/Docs/'
Assert-That ($n.IsDir -and $n.Path -eq 'docs') '結尾是 / 的是目錄請求'

Assert-That ((Format-PhysPath 'D:\') -eq 'D:\' -and (Format-PhysPath 'D:\Web\') -eq 'D:\Web' -and (Format-PhysPath '\\srv\share\') -eq '\\srv\share') '實體路徑：磁碟根目錄留著反斜線，其他拿掉結尾的反斜線'

# ---- 3. 登入頁 ----
Assert-That ((Get-LoginRel '~/Account/Login.aspx' '') -eq 'account/login.aspx') '登入頁：~/ 開頭'
Assert-That ((Get-LoginRel 'Login.aspx' '') -eq 'login.aspx') '登入頁：相對路徑'
Assert-That ((Get-LoginRel '' '') -eq 'login.aspx') '登入頁：沒寫就是 login.aspx'
Assert-That ((Get-LoginRel '~/' '') -eq '') '登入頁就是應用程式根目錄（~/）：根目錄放行'
Assert-That ((Get-LoginRel '/obts/Account/Login.aspx' 'obts') -eq 'account/login.aspx') '登入頁：站台的絕對路徑，換成相對於應用程式'
Assert-That ((Get-LoginRel '~/Account/Login.aspx?x=1' 'obts') -eq 'account/login.aspx') '登入頁：拿掉查詢字串'
Assert-That ($null -eq (Get-LoginRel 'https://sso.example.org/login' '')) '登入頁寫成完整網址：ASP.NET 不會自動放行'

# ---- 4. 規則 ----
$rules = Get-AspRules ((Read-XmlSafe -Text '<authorization><deny users="?" verbs="POST" /><allow roles="Admin" /></authorization>').DocumentElement)
Assert-That ($rules.Count -eq 2 -and -not (Test-RuleAnon $rules[0] 'GET') -and (Test-RuleAnon $rules[0] 'POST') -and -not (Test-RuleAnon $rules[1] 'GET')) '規則：只限 POST 的照方法判斷；只寫 roles 的管不到沒登入的人'

# ---- 5. 用真的設定檔測整個判斷 ----
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('nemesiis-test-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($tmp)
function Write-Cfg([string]$Rel, [string]$Xml) {
    $d = Join-Path $tmp $Rel
    [void][IO.Directory]::CreateDirectory($d)
    [IO.File]::WriteAllText((Join-Path $d 'web.config'), $Xml)
}
function Write-File([string]$Rel) {
    $p = Join-Path $tmp $Rel
    [void][IO.Directory]::CreateDirectory((Split-Path $p -Parent))
    [IO.File]::WriteAllText($p, 'x')
}
function New-Row([string]$SiteId, [string]$AppPath, [string]$Vdir, [string]$Rel, [string]$AllowSub = 'true') {
    return [pscustomobject]@{ SiteId = $SiteId; Site = ('S' + $SiteId); AppPath = $AppPath; VirtualDir = $Vdir; PhysicalPath = (Join-Path $tmp $Rel); AllowSubDirConfig = $AllowSub }
}
function Find-AppBy($Ctx, [string]$AppUrl) { return @($Ctx.Apps | Where-Object { $_.AppUrl -eq $AppUrl })[0] }
function Test-Hit($Ctx, [string]$Stem, [string]$Method = 'GET') { return ($null -ne (Get-AnonVerdict $Ctx $Stem $Method)) }
$formsDeny = '<configuration><system.web><authorization><deny users="?" /></authorization><authentication mode="Forms"><forms loginUrl="~/Account/Login.aspx" /></authentication></system.web></configuration>'
try {
    # A：像 OBTS 的網站
    Write-Cfg 'A' @'
<configuration>
  <system.web>
    <authorization><deny users="?" /></authorization>
    <authentication mode="Forms"><forms loginUrl="~/Account/Login.aspx" /></authentication>
  </system.web>
  <location path="Account/Login.aspx"><system.web><httpRuntime requestValidationMode="2.0" /></system.web></location>
  <location path="Public"><system.web><authorization><allow users="*" /></authorization></system.web></location>
  <location path="Staff Tools"><system.web><authorization><allow users="*" /></authorization></system.web></location>
</configuration>
'@
    Write-Cfg 'A\Account' '<configuration><system.web><authorization><deny users="?" /></authorization></system.web></configuration>'
    Write-File 'A\Docs\index.html'
    Write-File 'A\Pages\default.aspx'
    $ctx = New-SiteCtx '1' @(New-Row '1' '/' '/' 'A') $null
    $app = Find-AppBy $ctx ''
    Assert-That ($app.Forms -and $app.Exposed -and $app.LoginRel -eq 'account/login.aspx' -and -not $app.Incomplete) 'A：Forms＋根目錄擋沒登入的人，符合前提'
    Assert-That (Test-Hit $ctx '/App/P3045.aspx') 'A：要登入的頁面，列出'
    Assert-That (Test-Hit $ctx '/App/P3045.aspx' 'POST') 'A：要登入的頁面（POST），列出'
    Assert-That (Test-Hit $ctx '/App/Handler.ashx') 'A：要登入的處理常式（.ashx），列出'
    Assert-That (Test-Hit $ctx '/') 'A：根目錄（沒有靜態首頁），列出'
    Assert-That (-not (Test-Hit $ctx '/Account/Login.aspx')) 'A：登入頁，不列'
    Assert-That (-not (Test-Hit $ctx '/account/LOGIN.aspx')) 'A：登入頁（大小寫不同），不列'
    Assert-That (-not (Test-Hit $ctx '/Account/Login.aspx.')) 'A：登入頁的等價寫法，不列（本來就開放）'
    Assert-That (-not (Test-Hit $ctx '/Scripts/site.js')) 'A：靜態檔，不列'
    Assert-That (-not (Test-Hit $ctx '/WebResource.axd')) 'A：WebResource.axd，不列'
    Assert-That (-not (Test-Hit $ctx '/Public/info.aspx')) 'A：<location> 允許的路徑，不列'
    Assert-That (Test-Hit $ctx '/PublicX/info.aspx') 'A：名稱只是開頭相同的路徑（PublicX），照樣列出'
    Assert-That (-not (Test-Hit $ctx '/Staff+Tools/x.aspx')) 'A：資料夾名稱有空白（log 記成 +），對得到 <location> 的允許'
    Assert-That (Test-Hit $ctx '/App/P3045.aspx/x.css') 'A：a.aspx/x.css 執行的是 a.aspx，列出'
    Assert-That (-not (Test-Hit $ctx '/Docs/')) 'A：目錄由靜態首頁（index.html）回應，不列'
    Assert-That (Test-Hit $ctx '/Pages/') 'A：目錄由 default.aspx 回應，列出'
    $v = Get-AnonVerdict $ctx '/App/P3045.aspx.' 'GET'
    Assert-That ($null -ne $v -and $v.Marks -contains '結尾的點或空白' -and $v.Level.Where -eq 'web.config') 'A：結尾的點，列出、標記等價寫法，並寫出依據的設定檔'
    $v = Get-AnonVerdict $ctx '/App/P3045.aspx::$DATA' 'GET'
    Assert-That ($null -ne $v -and $v.Marks -contains '::$DATA') 'A：::$DATA，列出並標記'

    # B：同一個路徑，子資料夾自己的 web.config 比上層的 <location> 優先
    Write-Cfg 'B' '<configuration><system.web><authentication mode="Forms" /></system.web><location path="Staff"><system.web><authorization><allow users="*" /></authorization></system.web></location></configuration>'
    Write-Cfg 'B\Staff' '<configuration><system.web><authorization><deny users="?" /></authorization></system.web></configuration>'
    $ctx = New-SiteCtx '2' @(New-Row '2' '/' '/' 'B') $null
    Assert-That ((Find-AppBy $ctx '').Exposed -and (Test-Hit $ctx '/Staff/a.aspx') -and -not (Test-Hit $ctx '/home.aspx')) 'B：子資料夾自己擋，比上層 <location> 的允許優先'

    # C：IIS URL 授權一路累積：上層的 Deny 擋得住下層的 Allow；clear、remove 會拿掉
    $iisCfg = { param($Inner) '<configuration><system.webServer><security><authorization>' + $Inner + '</authorization></security></system.webServer></configuration>' }
    Write-Cfg 'C' ('<configuration><system.web><authentication mode="Forms" /></system.web><system.webServer><security><authorization><add accessType="Deny" users="?" /></authorization></security></system.webServer></configuration>')
    Write-Cfg 'C\Open' (& $iisCfg '<add accessType="Allow" users="*" />')
    Write-Cfg 'C\Cleared' (& $iisCfg '<clear /><add accessType="Allow" users="*" />')
    Write-Cfg 'C\Removed' (& $iisCfg '<remove users="?" />')
    $ctx = New-SiteCtx '3' @(New-Row '3' '/' '/' 'C') $null
    Assert-That ((Find-AppBy $ctx '').Exposed -and (Test-Hit $ctx '/a.aspx')) 'C：Forms＋IIS URL 授權擋沒登入的人，符合前提'
    Assert-That (Test-Hit $ctx '/Open/a.aspx') 'C：上層 IIS Deny、下層加 Allow：還是擋（Deny 優先）'
    Assert-That (-not (Test-Hit $ctx '/Cleared/a.aspx')) 'C：下層 clear 之後只有 Allow：不擋'
    Assert-That (-not (Test-Hit $ctx '/Removed/a.aspx')) 'C：下層 remove 拿掉 Deny：不擋'

    # D：只限某個 HTTP 方法的規則
    Write-Cfg 'D' '<configuration><system.web><authentication mode="Forms" /><authorization><deny users="?" verbs="POST" /></authorization></system.web></configuration>'
    $ctx = New-SiteCtx '4' @(New-Row '4' '/' '/' 'D') $null
    Assert-That ((Find-AppBy $ctx '').Exposed -and -not (Test-Hit $ctx '/a.aspx' 'GET') -and (Test-Hit $ctx '/a.aspx' 'POST')) 'D：只擋 POST：GET 不列、POST 列出'

    # E：inheritInChildApplications="false" 的設定不給子應用程式
    Write-Cfg 'E' '<configuration><location path="." inheritInChildApplications="false"><system.web><authentication mode="Forms" /><authorization><deny users="?" /></authorization></system.web></location></configuration>'
    Write-Cfg 'E2' '<configuration />'
    $ctx = New-SiteCtx '5' @((New-Row '5' '/' '/' 'E'), (New-Row '5' '/child' '/' 'E2')) $null
    Assert-That ((Find-AppBy $ctx '').Exposed -and -not (Find-AppBy $ctx 'child').Forms -and -not (Test-Hit $ctx '/child/a.aspx')) 'E：inheritInChildApplications="false"：子應用程式不繼承 Forms 與存取規則'

    # F：上層用 <location> 指定子應用程式的驗證方式與規則
    Write-Cfg 'F' '<configuration><location path="sub"><system.web><authentication mode="Forms" /><authorization><deny users="?" /></authorization></system.web></location></configuration>'
    Write-Cfg 'F2' '<configuration />'
    $ctx = New-SiteCtx '6' @((New-Row '6' '/' '/' 'F'), (New-Row '6' '/sub' '/' 'F2')) $null
    Assert-That (-not (Find-AppBy $ctx '').Forms -and (Find-AppBy $ctx 'sub').Exposed -and (Test-Hit $ctx '/sub/a.aspx')) 'F：上層 <location> 指到子應用程式：子應用程式用 Forms、符合前提'

    # G：上層只擋 /admin，旁邊的子應用程式不算；子應用程式自己全開也不算
    Write-Cfg 'G' '<configuration><system.web><authentication mode="Forms" /></system.web><location path="admin"><system.web><authorization><deny users="?" /></authorization></system.web></location></configuration>'
    Write-Cfg 'G2' '<configuration />'
    Write-Cfg 'H' $formsDeny
    Write-Cfg 'H2' '<configuration><system.web><authorization><allow users="*" /></authorization></system.web></configuration>'
    $ctx = New-SiteCtx '7' @((New-Row '7' '/' '/' 'G'), (New-Row '7' '/public' '/' 'G2')) $null
    Assert-That ((Find-AppBy $ctx '').Exposed -and (Find-AppBy $ctx 'public').Forms -and -not (Find-AppBy $ctx 'public').Exposed) 'G：上層只擋 /admin：旁邊的子應用程式不算符合前提'
    $ctx = New-SiteCtx '8' @((New-Row '8' '/' '/' 'H'), (New-Row '8' '/open' '/' 'H2')) $null
    Assert-That ((Find-AppBy $ctx '').Exposed -and -not (Find-AppBy $ctx 'open').Exposed -and -not (Test-Hit $ctx '/open/a.aspx') -and (Test-Hit $ctx '/x.aspx')) 'G：子應用程式自己允許所有人：不算符合前提、不列'

    # I、J：登入頁在應用程式根目錄；子應用程式只寫了 mode，登入頁照上層
    Write-Cfg 'I' '<configuration><system.web><authorization><deny users="?" /></authorization><authentication mode="Forms"><forms loginUrl="~/" /></authentication></system.web></configuration>'
    $ctx = New-SiteCtx '9' @(New-Row '9' '/' '/' 'I') $null
    Assert-That (-not (Test-Hit $ctx '/') -and (Test-Hit $ctx '/a.aspx')) 'I：登入頁就是根目錄（~/）：根目錄不列，其他頁面列出'
    Write-Cfg 'J' $formsDeny
    Write-Cfg 'J2' '<configuration><system.web><authentication mode="Forms" /></system.web></configuration>'
    $ctx = New-SiteCtx '10' @((New-Row '10' '/' '/' 'J'), (New-Row '10' '/c' '/' 'J2')) $null
    $c = Find-AppBy $ctx 'c'
    Assert-That ($c.LoginRel -eq 'account/login.aspx' -and -not (Test-Hit $ctx '/c/Account/Login.aspx') -and (Test-Hit $ctx '/c/x.aspx')) 'J：子應用程式只寫了 mode：登入頁照上層的設定'

    # K：兩個站台共用資料夾時，子資料夾的設定照網址歸屬；虛擬目錄指到別處時，原位置留下的設定不算
    Write-Cfg 'K' '<configuration><system.web><authentication mode="Forms" /></system.web></configuration>'
    Write-Cfg 'K\b' '<configuration><system.web><authorization><deny users="?" /></authorization></system.web></configuration>'
    $ctxA = New-SiteCtx '11' @(New-Row '11' '/' '/' 'K') $null
    $ctxB = New-SiteCtx '12' @(New-Row '12' '/' '/' 'K\b') $null
    Assert-That ((Find-AppBy $ctxA '').Exposed -and (Test-Hit $ctxA '/b/x.aspx') -and -not (Test-Hit $ctxA '/x.aspx')) 'K：別的站台用了這個子資料夾：本站台的 /b 照樣套用它的 web.config'
    Write-Cfg 'L' '<configuration><system.web><authentication mode="Forms" /></system.web></configuration>'
    Write-Cfg 'L\staff' '<configuration><system.web><authorization><deny users="?" /></authorization></system.web></configuration>'
    Write-Cfg 'M' '<configuration><system.web><authorization><allow users="*" /></authorization></system.web></configuration>'
    $ctx = New-SiteCtx '13' @((New-Row '13' '/' '/' 'L'), (New-Row '13' '/' '/staff' 'M')) $null
    Assert-That (-not (Test-Hit $ctx '/staff/x.aspx') -and -not (Find-AppBy $ctx '').Exposed) 'K：虛擬目錄 /staff 指到別處：原位置的 staff\web.config 不算'

    # S：上層 <location> 指到子應用程式又不給繼承：給那個子應用程式，不給更下層的應用程式
    Write-Cfg 'S' '<configuration><location path="sub" inheritInChildApplications="false"><system.web><authentication mode="Forms" /><authorization><deny users="?" /></authorization></system.web></location></configuration>'
    Write-Cfg 'S2' '<configuration />'
    Write-Cfg 'S3' '<configuration />'
    $ctx = New-SiteCtx '15' @((New-Row '15' '/' '/' 'S'), (New-Row '15' '/sub' '/' 'S2'), (New-Row '15' '/sub/deeper' '/' 'S3')) $null
    Assert-That ((Find-AppBy $ctx 'sub').Exposed -and (Test-Hit $ctx '/sub/a.aspx') -and -not (Find-AppBy $ctx 'sub/deeper').Forms -and -not (Test-Hit $ctx '/sub/deeper/a.aspx')) 'S：不給繼承的 <location> 指到子應用程式：給它本身，不給更下層的應用程式'

    # T：只擋 PUT：也算符合前提，PUT 列出、GET 不列
    Write-Cfg 'T' '<configuration><system.web><authentication mode="Forms" /><authorization><deny users="?" verbs="PUT" /></authorization></system.web></configuration>'
    $ctx = New-SiteCtx '16' @(New-Row '16' '/' '/' 'T') $null
    Assert-That ((Find-AppBy $ctx '').Exposed -and (Test-Hit $ctx '/api/x.ashx' 'PUT') -and -not (Test-Hit $ctx '/api/x.ashx' 'GET')) 'T：只擋 PUT：算符合前提；PUT 列出、GET 不列'

    # U：目錄請求用實際回應的預設文件判斷規則與登入頁
    Write-Cfg 'U' '<configuration><system.web><authentication mode="Forms"><forms loginUrl="~/Account/default.aspx" /></authentication></system.web><location path="Pages/default.aspx"><system.web><authorization><deny users="?" /></authorization></system.web></location><location path="Account"><system.web><authorization><deny users="?" /></authorization></system.web></location></configuration>'
    Write-File 'U\Pages\default.aspx'
    Write-File 'U\Account\default.aspx'
    $ctx = New-SiteCtx '17' @(New-Row '17' '/' '/' 'U') $null
    $v = Get-AnonVerdict $ctx '/Pages/' 'GET'
    Assert-That ($null -ne $v -and $v.Url -eq 'pages/default.aspx') 'U：目錄請求：只有預設文件 default.aspx 擋，照樣列出（依實際回應的頁面）'
    Assert-That (-not (Test-Hit $ctx '/Account/')) 'U：目錄的預設文件就是登入頁：不列'

    # V：上層擋、子應用程式的設定讀不完整：說符合前提，但註明實際可能不同；上層讀不完整，子應用程式也標
    Write-Cfg 'V' $formsDeny
    Write-Cfg 'V2' '<configuration><system.web><authorization configSource="..\outside.config" /></system.web></configuration>'
    $ctx = New-SiteCtx '18' @((New-Row '18' '/' '/' 'V'), (New-Row '18' '/child' '/' 'V2')) $null
    $vc = Find-AppBy $ctx 'child'
    Assert-That ($vc.Exposed -and $vc.Incomplete -and (Get-ExposureText $vc) -like '符合前提*實際可能不同*') 'V：子應用程式的設定讀不完整：符合前提但註明實際可能不同'
    Write-Cfg 'W' '<configuration><system.web><authentication mode="Forms" /><authorization configSource="..\outside.config" /></system.web></configuration>'
    Write-Cfg 'W2' '<configuration />'
    $ctx = New-SiteCtx '19' @((New-Row '19' '/' '/' 'W'), (New-Row '19' '/child' '/' 'W2')) $null
    $wc = Find-AppBy $ctx 'child'
    Assert-That ((Find-AppBy $ctx '').Incomplete -and $wc.Incomplete -and -not $wc.Exposed -and (Get-ExposureText $wc) -like '無法確認*') 'W：上層應用程式的設定讀不完整：子應用程式也標無法確認'

    # X：只允許 GET、POST，其他方法一律擋：用「其他方法」也測得出來
    Write-Cfg 'X' '<configuration><system.web><authentication mode="Forms" /><authorization><allow users="?" verbs="GET,POST" /><deny users="?" /></authorization></system.web></configuration>'
    $ctx = New-SiteCtx '21' @(New-Row '21' '/' '/' 'X') $null
    Assert-That ((Find-AppBy $ctx '').Exposed -and (Test-Hit $ctx '/a.ashx' 'PUT') -and -not (Test-Hit $ctx '/a.ashx' 'GET')) 'X：只允許 GET、POST、其他一律擋：算符合前提；PUT 列出、GET 不列'

    # Y：allowSubDirConfig="false"：IIS 不讀子資料夾的 web.config，這裡也不算
    Write-Cfg 'Y' '<configuration><system.web><authentication mode="Forms" /></system.web></configuration>'
    Write-Cfg 'Y\Admin' '<configuration><system.web><authorization><deny users="?" /></authorization></system.web></configuration>'
    $ctx = New-SiteCtx '22' @(New-Row '22' '/' '/' 'Y' 'false') $null
    Assert-That (-not (Find-AppBy $ctx '').Exposed -and -not (Test-Hit $ctx '/Admin/a.aspx')) 'Y：allowSubDirConfig="false"：子資料夾的 web.config 不算'

    # Z：預設文件照網站的設定（停用、自訂清單），登入頁設成 ~/ 時請求根目錄不列
    Write-Cfg 'Z' '<configuration><system.web><authorization><deny users="?" /></authorization><authentication mode="Forms" /></system.web><system.webServer><defaultDocument enabled="false" /></system.webServer></configuration>'
    Write-File 'Z\Docs\index.html'
    $ctx = New-SiteCtx '23' @(New-Row '23' '/' '/' 'Z') $null
    Assert-That (Test-Hit $ctx '/Docs/') 'Z：預設文件停用：目錄請求的 200 不是靜態首頁回的，列出'
    Write-Cfg 'Z2' '<configuration><system.web><authorization><deny users="?" /></authorization><authentication mode="Forms" /></system.web><system.webServer><defaultDocument><files><clear /><add value="home.aspx" /></files></defaultDocument></system.webServer></configuration>'
    Write-File 'Z2\Docs\index.html'
    Write-File 'Z2\Docs\home.aspx'
    $ctx = New-SiteCtx '24' @(New-Row '24' '/' '/' 'Z2') $null
    $v = Get-AnonVerdict $ctx '/Docs/' 'GET'
    Assert-That ($null -ne $v -and $v.Url -eq 'docs/home.aspx') 'Z：自訂的預設文件清單（clear 之後只有 home.aspx）：照清單判斷'
    Write-Cfg 'Z3' '<configuration><system.web><authorization><deny users="?" /></authorization><authentication mode="Forms"><forms loginUrl="~/" /></authentication></system.web></configuration>'
    Write-File 'Z3\default.aspx'
    $ctx = New-SiteCtx '25' @(New-Row '25' '/' '/' 'Z3') $null
    Assert-That (-not (Test-Hit $ctx '/') -and (Test-Hit $ctx '/x.aspx')) 'Z：登入頁設成 ~/、根目錄由 default.aspx 回應：請求根目錄不列'

    # N：有設定檔讀不到：標「無法確認」，不說「不符合」
    Write-Cfg 'N' '<configuration><system.web><authentication mode="Forms" /></system.web></configuration>'
    Write-Cfg 'N\Bad' 'not xml'
    $before = $CfgProblems.Count
    $ctx = New-SiteCtx '14' @(New-Row '14' '/' '/' 'N') $null
    $nApp = Find-AppBy $ctx ''
    Assert-That ($nApp.Forms -and $nApp.Incomplete -and -not $nApp.Exposed -and $CfgProblems.Count -gt $before) 'N：有設定檔不是正確的 XML：標成無法確認，並記進缺口'
}
catch { Assert-That $false ('測試資料建立或判斷時出錯：' + $_.Exception.Message) }

# ---- 6. configSource、找設定檔 ----
try {
    $P = Join-Path $tmp 'P'
    [void][IO.Directory]::CreateDirectory((Join-Path $P 'real'))
    $cfg = Join-Path $P 'web.config'
    $before = $CfgProblems.Count
    Assert-That ($null -eq (Get-CfgSourcePath $cfg '..\x.config') -and $CfgProblems.Count -eq $before + 1) 'configSource 用 .. 指到資料夾以外：不讀，記下原因'
    Assert-That ($null -eq (Get-CfgSourcePath $cfg 'C:\x.config')) 'configSource 是絕對路徑：不讀'
    Assert-That ((Get-CfgSourcePath $cfg 'real\a.config') -eq (Join-Path $P 'real\a.config')) 'configSource 在子資料夾裡：照讀'
    [void](cmd /c mklink /J (Join-Path $P 'link') (Join-Path $P 'real') 2>&1)
    if (Test-Path -LiteralPath (Join-Path $P 'link')) {
        Assert-That ($null -eq (Get-CfgSourcePath $cfg 'link\a.config')) 'configSource 的路徑經過連結資料夾：不讀'
        Write-Cfg 'P\real' '<configuration />'
        $notes = New-Object System.Collections.Generic.List[string]
        $fw = Find-WebConfigs $P '' @() $notes
        Assert-That (@($fw.Configs | Where-Object { $_.Rel -eq 'link' }).Count -eq 0 -and @($fw.Configs | Where-Object { $_.Rel -eq 'real' }).Count -eq 1 -and ($notes -join '') -like '*連結資料夾*' -and $fw.Incomplete) '找設定檔：不進連結資料夾，記下來並標成不完整'
        Assert-That ($null -eq (Resolve-SafeChild $P 'link\a.config') -and $script:UnsafeWhy -like '*連結*') '另一個檔的路徑經過連結資料夾：不讀（applicationHost.config 也用同一個檢查）'
    } else { Write-Host '略過  建不了連結資料夾（mklink /J），連結相關的兩項沒測' -ForegroundColor Yellow }
    # 深度上限：超過的不找，標成不完整
    $saved = $MaxCfgDepth; $MaxCfgDepth = 2
    Write-Cfg 'Q\a\b\c' '<configuration />'
    $notes = New-Object System.Collections.Generic.List[string]
    $fw = Find-WebConfigs (Join-Path $tmp 'Q') '' @() $notes
    $MaxCfgDepth = $saved
    Assert-That ($fw.Incomplete -and $fw.Configs.Count -eq 0 -and ($notes -join '') -like '*層的子資料夾沒有找*') '找設定檔：超過深度上限的不找，標成不完整'
    # configSource 指到的檔讀進來
    Write-Cfg 'R' '<configuration><system.web><authentication mode="Forms" /><authorization configSource="auth.config" /></system.web></configuration>'
    [IO.File]::WriteAllText((Join-Path $tmp 'R\auth.config'), '<authorization><deny users="?" /></authorization>')
    $ctx = New-SiteCtx '20' @(New-Row '20' '/' '/' 'R') $null
    Assert-That ((Find-AppBy $ctx '').Exposed -and (Test-Hit $ctx '/a.aspx')) 'configSource 指到的另一個檔：照著讀'
}
catch { Assert-That $false ('configSource、找設定檔的測試出錯：' + $_.Exception.Message) }
finally {
    if (Test-Path -LiteralPath (Join-Path $tmp 'P\link')) { [void](cmd /c rmdir (Join-Path $tmp 'P\link') 2>&1) }
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ''
if ($script:fail -eq 0) { Write-Host '函式測試全部通過' -ForegroundColor Green; exit 0 }
Write-Host ('函式測試有 {0} 項失敗' -f $script:fail) -ForegroundColor Red
exit 1
