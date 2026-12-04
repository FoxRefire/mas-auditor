#Requires -Version 5.1
<#
.SYNOPSIS
  Read-only check for traces left by Microsoft Activation Scripts on a Windows PC.

.DESCRIPTION
  Inspects license channel, KMS configuration, scheduled tasks, Office hook DLLs,
  and the local license store. Does not change the system, install a key, or use the network.
  Run this on the Windows PC being checked, from an elevated PowerShell window.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File .\Check-MarketplaceLicense.ps1

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File .\Check-MarketplaceLicense.ps1 -ReportPath C:\Temp\LicenseAudit.txt
#>
[CmdletBinding()]
param(
    [string]$ReportPath,
    [switch]$Json
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$Script:Findings = New-Object System.Collections.Generic.List[object]
$Script:Products = New-Object System.Collections.Generic.List[object]
$Script:Limitations = New-Object System.Collections.Generic.List[string]

$WindowsAppId = '55c92734-d682-4d71-983e-d6ec3f16059f'
$OfficeAppId = '0ff1ce15-a989-479d-af46-f275c6370663'
$NormalKmsMinutes = 259200

# Hosts and addresses written by this repository's Online KMS / KMS38 / TSforge paths.
# Used only as indicators. Matching them does not contact those hosts.
$SuspiciousKmsTargets = @(
    'kms.03k.org',
    'kms-default.cangshui.net',
    'kms.sixyin.com',
    'kms.moeclub.org',
    'kms.cgtsoft.com',
    'kms.idina.cn',
    'kms.moeyuuko.com',
    'xincheng213618.cn',
    'kms.loli.best',
    'kms.mc06.net',
    'kms.0t.net.cn',
    'win.kms.pub',
    'kms.wxlost.com',
    'kms.moeyuuko.top',
    'kms.ghxi.com',
    '222.184.9.98',
    '10.0.0.10',
    '127.0.0.2'
)

$ActivatorTaskNames = @(
    'Activation-Renewal',
    'Activation-Run_Once',
    'Online_KMS_Activation_Script-Renewal',
    'Online_KMS_Activation_Script-Run_Once'
)

function Add-Finding {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('High', 'Medium', 'Low', 'Info')][string]$Severity,
        [Parameter(Mandatory = $true)][string]$Category,
        [Parameter(Mandatory = $true)][string]$Title,
        [Parameter(Mandatory = $true)][string]$Detail
    )
    $Script:Findings.Add([pscustomobject]@{
            Severity = $Severity
            Category = $Category
            Title    = $Title
            Detail   = $Detail
        }) | Out-Null
}

function Add-Limitation {
    param([Parameter(Mandatory = $true)][string]$Text)
    $Script:Limitations.Add($Text) | Out-Null
}

function Get-KeySuffix {
    param([string]$Key)
    if ([string]::IsNullOrWhiteSpace($Key)) { return $null }
    $clean = ($Key -replace '[^A-Za-z0-9]', '')
    if ($clean.Length -lt 5) { return $null }
    return $clean.Substring($clean.Length - 5).ToUpperInvariant()
}

function Get-LicenseChannel {
    param([string]$Description)
    if ([string]::IsNullOrWhiteSpace($Description)) { return 'Unknown' }
    if ($Description -match 'VOLUME_KMSCLIENT') { return 'VolumeKmsClient' }
    if ($Description -match 'VOLUME_MAK') { return 'VolumeMak' }
    if ($Description -match 'VOLUME_KMS') { return 'VolumeKms' }
    if ($Description -match 'OEM_DM') { return 'OemDigital' }
    if ($Description -match 'OEM_COA') { return 'OemCoa' }
    if ($Description -match 'OEM_SLP') { return 'OemSlp' }
    if ($Description -match 'OEM') { return 'Oem' }
    if ($Description -match 'RETAIL') { return 'Retail' }
    if ($Description -match 'VOLUME') { return 'Volume' }
    return 'Unknown'
}

function Get-ChannelLabel {
    param([string]$Channel)
    switch ($Channel) {
        'VolumeKmsClient' { 'ボリューム（KMSクライアント）' }
        'VolumeMak' { 'ボリューム（MAK）' }
        'VolumeKms' { 'ボリューム（KMS）' }
        'OemDigital' { 'OEMデジタル' }
        'OemCoa' { 'OEM（COA）' }
        'OemSlp' { 'OEM（SLP）' }
        'Oem' { 'OEM' }
        'Retail' { 'リテール' }
        'Volume' { 'ボリューム' }
        default { '不明' }
    }
}

function Get-StatusLabel {
    param($Status)
    switch ([string]$Status) {
        '0' { '未認証' }
        '1' { 'ライセンス認証済み' }
        '2' { '初期猶予期間' }
        '3' { '猶予期間（期限切れ後）' }
        '4' { '非正規の猶予' }
        '5' { '通知モード' }
        '6' { '延長猶予' }
        default { "状態コード $Status" }
    }
}

function Get-ProductFamily {
    param([string]$ApplicationId)
    if ($ApplicationId -eq $WindowsAppId) { return 'Windows' }
    if ($ApplicationId -eq $OfficeAppId) { return 'Office' }
    return 'Other'
}

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-SuspiciousTarget {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    $needle = $Value.Trim().TrimEnd('.').ToLowerInvariant()
    foreach ($item in $SuspiciousKmsTargets) {
        if ($needle -eq $item.ToLowerInvariant()) { return $true }
    }
    return $false
}

function Get-GraceSnapshot {
    param($Minutes)
    $snapshot = [pscustomobject]@{
        Minutes = $null
        Expiry  = $null
        Kind    = 'Unknown'
        Text    = '取得できません'
    }
    if ($null -eq $Minutes) { return $snapshot }
    if ($Minutes -is [string] -and [string]::IsNullOrWhiteSpace($Minutes)) { return $snapshot }
    $value = [int64]$Minutes
    $snapshot.Minutes = $value
    if ($value -le 0) {
        $snapshot.Kind = 'None'
        $snapshot.Text = '残り猶予なし（恒久認証のときの表示）'
        return $snapshot
    }
    if ($value -ge 4000000000) {
        $snapshot.Kind = 'Sentinel'
        $snapshot.Text = '残り猶予の値が異常です'
        return $snapshot
    }
    $maxMinutes = ([datetime]::MaxValue - [datetime]::Now).TotalMinutes
    if ($value -ge $maxMinutes) {
        $snapshot.Kind = 'FarFuture'
        $snapshot.Text = '残り猶予が西暦9999年を超えます'
        return $snapshot
    }
    $expiry = [datetime]::Now.AddMinutes($value)
    $snapshot.Expiry = $expiry
    $snapshot.Text = ('{0:yyyy-MM-dd} 頃まで（約{1}日）' -f $expiry, [math]::Round($value / 1440, 1))
    if ($expiry.Year -ge 2038 -or $value -gt $NormalKmsMinutes) {
        $snapshot.Kind = 'LongerThanKms'
    }
    elseif ($value -eq $NormalKmsMinutes) {
        $snapshot.Kind = 'NormalKmsWindow'
    }
    else {
        $snapshot.Kind = 'ShorterThanKms'
    }
    return $snapshot
}

function Test-FileContainsMarker {
    param(
        [string]$Path,
        [string]$Marker
    )
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $ascii = [System.Text.Encoding]::ASCII.GetString($bytes)
    $unicode = [System.Text.Encoding]::Unicode.GetString($bytes)
    return ($ascii.IndexOf($Marker, [StringComparison]::Ordinal) -ge 0) -or ($unicode.IndexOf($Marker, [StringComparison]::Ordinal) -ge 0)
}

function Get-NamedFiles {
    param(
        [string]$Root,
        [string[]]$Names,
        [int]$Depth,
        [int]$MaxDepth
    )
    if ($Depth -gt $MaxDepth) { return }
    if ([string]::IsNullOrWhiteSpace($Root) -or -not (Test-Path -LiteralPath $Root)) { return }
    $children = @(Get-ChildItem -LiteralPath $Root -Force -ErrorAction SilentlyContinue)
    foreach ($child in $children) {
        if (-not $child.PSIsContainer) {
            if ($Names -contains $child.Name.ToLowerInvariant()) {
                $child
            }
        }
        elseif ($Depth -lt $MaxDepth) {
            Get-NamedFiles -Root $child.FullName -Names $Names -Depth ($Depth + 1) -MaxDepth $MaxDepth
        }
    }
}

function Get-OfficeSearchRoots {
    $roots = New-Object System.Collections.Generic.List[string]
    foreach ($base in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if ([string]::IsNullOrWhiteSpace($base)) { continue }
        foreach ($name in @('Microsoft Office', 'Microsoft Office 15', 'Microsoft Office 16')) {
            $candidate = Join-Path $base $name
            if (Test-Path -LiteralPath $candidate) { $roots.Add($candidate) | Out-Null }
        }
    }
    $registryPaths = @(
        'HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Office\ClickToRun\Configuration',
        'HKLM:\SOFTWARE\Microsoft\Office\15.0\ClickToRun',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Office\15.0\ClickToRun',
        'HKLM:\SOFTWARE\Microsoft\Office\16.0\ClickToRun',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Office\16.0\ClickToRun'
    )
    foreach ($version in 14, 15, 16) {
        $registryPaths += "HKLM:\SOFTWARE\Microsoft\Office\$version.0\Common\InstallRoot"
        $registryPaths += "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Office\$version.0\Common\InstallRoot"
    }
    foreach ($path in $registryPaths) {
        if (-not (Test-Path -LiteralPath $path)) { continue }
        $props = Get-ItemProperty -LiteralPath $path -ErrorAction SilentlyContinue
        if (-not $props) { continue }
        foreach ($valueName in @('InstallPath', 'Path', 'ClientFolder')) {
            $property = $props.PSObject.Properties[$valueName]
            if (-not $property) { continue }
            $value = [string]$property.Value
            if (-not [string]::IsNullOrWhiteSpace($value) -and (Test-Path -LiteralPath $value)) {
                $roots.Add($value) | Out-Null
            }
        }
    }
    return @($roots | Select-Object -Unique)
}

function Read-LicenseState {
    $service = Get-CimInstance -ClassName SoftwareLicensingService
    $domain = Get-CimInstance -ClassName Win32_ComputerSystem
    $products = @(Get-CimInstance -ClassName SoftwareLicensingProduct | Where-Object { $_.PartialProductKey })
    return [pscustomobject]@{
        Service  = $service
        Computer = $domain
        Products = $products
    }
}

function Add-ProductFindings {
    param($State)
    $firmwareSuffix = Get-KeySuffix -Key $State.Service.OA3xOriginalProductKey
    $partOfDomain = [bool]$State.Computer.PartOfDomain
    if ($firmwareSuffix) {
        Add-Finding -Severity Info -Category 'Firmware' -Title 'ファームウェアにOEMキーがあります' -Detail ("マザーボードのACPI MSDMテーブルにOEMキーがあります。表示するのは末尾5文字だけです: {0}" -f $firmwareSuffix)
    }
    else {
        Add-Finding -Severity Info -Category 'Firmware' -Title 'ファームウェアにOEMキーがありません' -Detail '自作PCや一部の流通品では最初から無いことがあります。大手メーカーのプリインストールPCでは、通常このキーがあります。'
    }

    $relevant = @($State.Products | Where-Object {
            $_.ApplicationID -eq $WindowsAppId -or $_.ApplicationID -eq $OfficeAppId
        })
    if ($relevant.Count -eq 0) {
        Add-Finding -Severity Info -Category 'License' -Title 'プロダクトキーが入っていません' -Detail 'Windows / Office に、部分プロダクトキーを持つライセンスが見つかりません。'
        return
    }

    foreach ($product in $relevant) {
        $family = Get-ProductFamily -ApplicationId $product.ApplicationID
        $channel = Get-LicenseChannel -Description $product.Description
        $grace = Get-GraceSnapshot -Minutes $product.GracePeriodRemaining
        $partial = ([string]$product.PartialProductKey).ToUpperInvariant()
        $name = [string]$product.Name
        $Script:Products.Add([pscustomobject]@{
                Family  = $family
                Name    = $name
                Channel = (Get-ChannelLabel -Channel $channel)
                Status  = (Get-StatusLabel -Status $product.LicenseStatus)
                Partial = $partial
                Grace   = $grace.Text
            }) | Out-Null

        $summary = "名前: $name / チャネル: $(Get-ChannelLabel -Channel $channel) / 状態: $(Get-StatusLabel -Status $product.LicenseStatus) / キー末尾: $partial / 猶予: $($grace.Text)"
        Add-Finding -Severity Info -Category $family -Title 'ライセンスの状態' -Detail $summary

        $volume = $channel -in @('VolumeKmsClient', 'VolumeMak', 'VolumeKms', 'Volume')
        if ($grace.Kind -in @('LongerThanKms', 'FarFuture')) {
            Add-Finding -Severity High -Category $family -Title 'KMSの通常期限を超える猶予があります' -Detail ("{0} の残り猶予が180日を超えています。KMS38 または TSforge の KMS4k が残す状態です。{1}" -f $name, $grace.Text)
        }
        if ($volume -and -not $partOfDomain) {
            Add-Finding -Severity Medium -Category $family -Title 'ドメイン未参加のPCにボリュームライセンスがあります' -Detail ("{0} は個人向けのリテール/OEMではなくボリュームライセンスです。会社のドメインに参加していない流通PCでは、販売店によるKMS認証と一致します。公開KMSサーバーや180日を超える猶予があれば、このツールの痕跡として別項目で出します。" -f $name)
        }
        elseif ($volume -and $partOfDomain) {
            Add-Finding -Severity Low -Category $family -Title 'ドメイン参加PCのボリュームライセンスです' -Detail ("{0} はボリュームライセンスです。会社の正規KMSの可能性もあるため、公開KMSサーバーや更新タスクが無いかを合わせて見てください。" -f $name)
        }

        if ($family -eq 'Windows' -and $firmwareSuffix -and $partial -and ($partial -ne $firmwareSuffix)) {
            if ($product.LicenseStatus -eq 1) {
                Add-Finding -Severity Medium -Category 'Windows' -Title '導入済みキーがファームウェアのOEMキーと違います' -Detail ("ファームウェアの末尾は {0}、今入っているキーの末尾は {1} です。出荷時のOEMキーとは別のキーで認証されています。正規のエディションアップグレードでもこうなりますが、HWIDやTSforgeで汎用キーに差し替えたときも同じです。" -f $firmwareSuffix, $partial)
            }
        }
        if ($family -eq 'Windows' -and $product.LicenseStatus -eq 1 -and $channel -eq 'Retail' -and $grace.Kind -eq 'None') {
            Add-Finding -Severity Low -Category 'Windows' -Title '恒久のリテール認証に見えます' -Detail 'HWID が成功したあとの表示は、Microsoftアカウントに紐づく正規のデジタルライセンスと同じです。この行だけでは不正認証と断定できません。'
        }
    }
}

function Add-KmsFindings {
    param($State)
    $values = New-Object System.Collections.Generic.List[object]
    if ($State.Service.KeyManagementServiceMachine) {
        $values.Add([pscustomobject]@{ Source = 'SoftwareLicensingService.KeyManagementServiceMachine'; Value = [string]$State.Service.KeyManagementServiceMachine }) | Out-Null
    }
    if ($State.Service.DiscoveredKeyManagementServiceMachineName) {
        $values.Add([pscustomobject]@{ Source = 'SoftwareLicensingService.DiscoveredKeyManagementServiceMachineName'; Value = [string]$State.Service.DiscoveredKeyManagementServiceMachineName }) | Out-Null
    }
    foreach ($product in $State.Products) {
        foreach ($propertyName in @('KeyManagementServiceMachine', 'DiscoveredKeyManagementServiceMachineName')) {
            $property = $product.PSObject.Properties[$propertyName]
            if ($property -and -not [string]::IsNullOrWhiteSpace([string]$property.Value)) {
                $values.Add([pscustomobject]@{ Source = "$($product.Name).$propertyName"; Value = [string]$property.Value }) | Out-Null
            }
        }
    }

    $registryRoots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform',
        'HKLM:\SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\OfficeSoftwareProtectionPlatform'
    )
    foreach ($root in $registryRoots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $keys = @()
        $keys += Get-Item -LiteralPath $root -ErrorAction SilentlyContinue
        $keys += Get-ChildItem -LiteralPath $root -Recurse -ErrorAction SilentlyContinue
        foreach ($key in $keys) {
            $props = Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction SilentlyContinue
            if ($props -and $props.PSObject.Properties['KeyManagementServiceName'] -and -not [string]::IsNullOrWhiteSpace([string]$props.KeyManagementServiceName)) {
                $values.Add([pscustomobject]@{ Source = $key.Name; Value = [string]$props.KeyManagementServiceName }) | Out-Null
            }
        }
    }

    $seen = @{}
    foreach ($entry in $values) {
        $token = ('{0}|{1}' -f $entry.Source, $entry.Value).ToLowerInvariant()
        if ($seen.ContainsKey($token)) { continue }
        $seen[$token] = $true
        if (Test-SuspiciousTarget -Value $entry.Value) {
            $reason = 'このリポジトリの Online KMS が書く公開サーバー、または KMS38 / TSforge が書くローカルアドレスです。'
            if ($entry.Value -eq '127.0.0.2') { $reason = '127.0.0.2 は KMS38 の認証を維持するために書かれるアドレスです。' }
            if ($entry.Value -eq '10.0.0.10') { $reason = '10.0.0.10 は実在しないプレースホルダで、TSforge の KMS4k と Online KMS の片方が残します。' }
            Add-Finding -Severity High -Category 'KMS' -Title '不正認証用のKMSサーバーが設定されています' -Detail ("{0} = {1}。{2}" -f $entry.Source, $entry.Value, $reason)
        }
        else {
            $severity = 'Medium'
            if ([bool]$State.Computer.PartOfDomain) { $severity = 'Low' }
            Add-Finding -Severity $severity -Category 'KMS' -Title 'KMSサーバー名が設定されています' -Detail ("{0} = {1}。公開リストとは一致しません。ドメイン参加PCなら社内KMSのことがあります。" -f $entry.Source, $entry.Value)
        }
    }

    if ($State.Service.IsKeyManagementServiceMachine -eq 1 -and -not [bool]$State.Computer.PartOfDomain) {
        Add-Finding -Severity High -Category 'KMS' -Title 'このPC自身がKMSホストになっています' -Detail '個人向けに販売されたPCがKMSホストになることは通常ありません。'
    }
}

function Add-TaskAndFileFindings {
    $taskRoot = Join-Path $env:SystemRoot 'System32\Tasks'
    $taskFiles = @()
    if (Test-Path -LiteralPath $taskRoot) {
        $taskFiles = @(Get-ChildItem -LiteralPath $taskRoot -Recurse -File -Force -ErrorAction SilentlyContinue)
    }
    foreach ($file in $taskFiles) {
        $matchedName = $false
        foreach ($name in $ActivatorTaskNames) {
            if ($file.Name -eq $name) {
                $matchedName = $true
                break
            }
        }
        if ($file.FullName -match 'R@1n-KMS') { $matchedName = $true }
        if (-not $matchedName) { continue }
        Add-Finding -Severity High -Category 'Task' -Title '認証の自動更新タスクがあります' -Detail ("タスクファイル: {0}。Online KMS は週次で再認証するタスクを残します。古い版は R@1n-KMS というタスクも残します。" -f $file.FullName)
    }

    $folders = New-Object System.Collections.Generic.List[string]
    if ($env:ProgramFiles) { $folders.Add((Join-Path $env:ProgramFiles 'Activation-Renewal')) | Out-Null }
    if (${env:ProgramFiles(x86)}) { $folders.Add((Join-Path ${env:ProgramFiles(x86)} 'Activation-Renewal')) | Out-Null }
    if ($env:ProgramData) {
        $folders.Add((Join-Path $env:ProgramData 'Activation-Renewal')) | Out-Null
        $folders.Add((Join-Path $env:ProgramData 'Microsoft\Windows\ClipSVC\GenuineTicket')) | Out-Null
    }
    foreach ($folder in $folders) {
        if ([string]::IsNullOrWhiteSpace($folder) -or -not (Test-Path -LiteralPath $folder)) { continue }
        $files = @(Get-ChildItem -LiteralPath $folder -Force -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
        if ($folder -match 'GenuineTicket') {
            $ticket = @($files | Where-Object { $_ -like 'Genuine*' -or $_ -like '*.xml' })
            if ($ticket.Count -gt 0) {
                Add-Finding -Severity Medium -Category 'File' -Title 'デジタルライセンスのチケットファイルが残っています' -Detail ("{0} に {1} があります。HWID は成功するとこのファイルを消すので、中断した実行か、別のチケットインストールの残りです。" -f $folder, ($ticket -join ', '))
            }
            continue
        }
        Add-Finding -Severity High -Category 'File' -Title 'Online KMSの更新用フォルダがあります' -Detail ("{0} （{1}）" -f $folder, ($(if ($files.Count) { $files -join ', ' } else { '空のフォルダ' })))
    }
}

function Add-OhookFindings {
    $names = @('sppc.dll', 'sppc32.dll', 'sppc64.dll', 'sppcs.dll')
    $roots = @(Get-OfficeSearchRoots)
    if ($roots.Count -eq 0) {
        Add-Finding -Severity Info -Category 'Office' -Title 'Officeのインストール先が見つかりません' -Detail 'Officeが入っていないか、標準以外の場所だけにあります。'
        return
    }
    $hits = New-Object System.Collections.Generic.List[string]
    foreach ($root in $roots) {
        $files = @(Get-NamedFiles -Root $root -Names $names -Depth 0 -MaxDepth 8)
        foreach ($file in $files) {
            $signature = '署名を確認できません'
            try {
                $sig = Get-AuthenticodeSignature -LiteralPath $file.FullName
                $signature = "署名状態: $($sig.Status)"
                if ($sig.SignerCertificate) { $signature = "$signature / 発行元: $($sig.SignerCertificate.Subject)" }
            }
            catch { }
            $hits.Add(("{0} （{1}）" -f $file.FullName, $signature)) | Out-Null
        }
    }
    $uniqueHits = @($hits | Select-Object -Unique)
    if ($uniqueHits.Count -eq 0) {
        Add-Finding -Severity Info -Category 'Office' -Title 'OfficeフォルダにOhookのDLLはありません' -Detail ("確認した場所: {0}" -f ($roots -join '; '))
        return
    }
    foreach ($hit in $uniqueHits) {
        Add-Finding -Severity High -Category 'Office' -Title 'OfficeのライセンスDLLが差し替えられています' -Detail ("{0}。正規のOfficeはフォルダ内に sppc.dll を置きません。Ohook はここへフックDLLを置きます。" -f $hit)
    }
}

function Add-StoreMarkerFindings {
    $paths = @(
        (Join-Path $env:SystemRoot 'System32\spp\store\2.0\data.dat'),
        (Join-Path $env:SystemRoot 'System32\spp\store\2.0\tokens.dat'),
        (Join-Path $env:SystemRoot 'System32\spp\store\2.0\cache.dat'),
        (Join-Path $env:SystemRoot 'ServiceProfiles\NetworkService\AppData\Roaming\Microsoft\SoftwareProtectionPlatform\tokens.dat'),
        (Join-Path $env:ProgramData 'Microsoft\OfficeSoftwareProtectionPlatform\tokens.dat'),
        (Join-Path $env:ProgramData 'Microsoft\Windows\ClipSVC\tokens.dat')
    )
    $checked = 0
    foreach ($path in $paths) {
        if (-not (Test-Path -LiteralPath $path)) { continue }
        $checked++
        try {
            if (Test-FileContainsMarker -Path $path -Marker 'massgrave.dev') {
                Add-Finding -Severity High -Category 'Store' -Title 'ライセンスストアにツール固有の文字列があります' -Detail ("{0} に massgrave.dev が含まれます。TSforge がモダンWindowsのKMSバインドへ書く値です。" -f $path)
            }
        }
        catch {
            Add-Limitation -Text ("ライセンスストアを読めませんでした: {0}" -f $path)
        }
    }
    if ($checked -eq 0) {
        Add-Limitation -Text 'ライセンスストアのファイルが見つかりません。管理者として実行していない可能性があります。'
    }
}

function Add-HistoryFindings {
    $needles = @('get.activated.win', 'massgrave.dev', 'MAS_AIO', 'Microsoft-Activation-Scripts')
    $pattern = ($needles | ForEach-Object { [regex]::Escape($_) }) -join '|'
    $historyFiles = @()
    if ($env:SystemDrive) {
        $usersRoot = Join-Path $env:SystemDrive 'Users'
        if (Test-Path -LiteralPath $usersRoot) {
            $historyFiles = @(Get-ChildItem -Path (Join-Path $usersRoot '*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt') -Force -ErrorAction SilentlyContinue)
        }
    }
    foreach ($file in $historyFiles) {
        $lines = @(Select-String -LiteralPath $file.FullName -Pattern $pattern -ErrorAction SilentlyContinue)
        if ($lines.Count -eq 0) { continue }
        $haystack = (@($lines | ForEach-Object { $_.Line }) -join "`n")
        $markers = @($needles | Where-Object { $haystack -match [regex]::Escape($_) })
        Add-Finding -Severity High -Category 'History' -Title 'PowerShell履歴にこのツールの実行痕があります' -Detail ("{0} に {1} があります。履歴は削除できるので、無いことは未使用の証明になりません。" -f $file.FullName, ($markers -join ', '))
    }
}

function Add-HostsFindings {
    $hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    if (-not (Test-Path -LiteralPath $hostsPath)) { return }
    $lines = @(Get-Content -LiteralPath $hostsPath -ErrorAction SilentlyContinue)
    foreach ($line in $lines) {
        $trimmed = $line.Trim()
        if ($trimmed.Length -eq 0 -or $trimmed.StartsWith('#')) { continue }
        $parts = @($trimmed -split '\s+' | Where-Object { $_ })
        if ($parts.Count -lt 2) { continue }
        $ip = $parts[0]
        $hosts = $parts[1..($parts.Count - 1)]
        foreach ($hostName in $hosts) {
            $loopback = $ip -in @('127.0.0.1', '0.0.0.0', '::1')
            if ((Test-SuspiciousTarget -Value $hostName) -or ($loopback -and $hostName -match 'kms|activation|massgrave|activated\.win')) {
                Add-Finding -Severity High -Category 'Hosts' -Title 'hostsファイルがライセンスサーバーを別アドレスへ向けています' -Detail ("{0} {1}。今の Online KMS はhostsを書き換えません。古いKMSツールや、認証サーバーを塞ぐ改変の痕跡です。" -f $ip, $hostName)
            }
        }
    }
}

function Get-Verdict {
    $high = @($Script:Findings | Where-Object { $_.Severity -eq 'High' })
    $medium = @($Script:Findings | Where-Object { $_.Severity -eq 'Medium' })
    $licensedRetail = @($Script:Findings | Where-Object { $_.Title -eq '恒久のリテール認証に見えます' })
    if ($high.Count -gt 0) {
        return [pscustomobject]@{
            Code     = 'UnauthorizedTraces'
            ExitCode = 2
            Text     = 'このPCには、このツールによる不正なライセンス認証と一致する痕跡があります。販売時からこの状態なら、正規ライセンスとして扱うのは危険です。'
        }
    }
    if ($medium.Count -gt 0) {
        return [pscustomobject]@{
            Code     = 'InconsistentWithConsumerLicense'
            ExitCode = 1
            Text     = 'このツール固有のファイルは見つかりませんでしたが、個人向けPCの正規OEM/リテールとは一致しないライセンス状態です。流通段階で別の方法により認証された可能性が高いです。'
        }
    }
    $corporateVolume = @($Script:Findings | Where-Object { $_.Title -eq 'ドメイン参加PCのボリュームライセンスです' })
    if ($corporateVolume.Count -gt 0) {
        return [pscustomobject]@{
            Code     = 'CorporateVolume'
            ExitCode = 0
            Text     = 'ドメインに参加したPCのボリュームライセンスです。社内の正規KMSである可能性があり、このツール固有のサーバーやタスクは見つかりませんでした。'
        }
    }
    if ($licensedRetail.Count -gt 0) {
        return [pscustomobject]@{
            Code     = 'AmbiguousDigitalLicense'
            ExitCode = 0
            Text     = '恒久のリテール認証に見えます。HWIDは成功後にチケットを消すため、正規のデジタルライセンスと同じ表示になります。設定の「ライセンス認証」にMicrosoftアカウントとのリンクがあるか、販売店の正規キーの証明があるかを確認してください。'
        }
    }
    return [pscustomobject]@{
        Code     = 'NoKnownTraces'
        ExitCode = 0
        Text     = 'このツールが残す既知の痕跡は見つかりませんでした。痕跡が無いことは、正規ライセンスである証明にはなりません。'
    }
}

function Get-ReportText {
    param($Verdict, $State)
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add('マーケットPC ライセンス痕跡レポート') | Out-Null
    $lines.Add(('作成日時: {0:yyyy-MM-dd HH:mm:ss}' -f (Get-Date))) | Out-Null
    $lines.Add(('コンピューター: {0}' -f $State.Computer.Name)) | Out-Null
    $lines.Add(('メーカー / モデル: {0} / {1}' -f $State.Computer.Manufacturer, $State.Computer.Model)) | Out-Null
    $lines.Add(('ドメイン参加: {0}' -f $(if ($State.Computer.PartOfDomain) { $State.Computer.Domain } else { 'いいえ' }))) | Out-Null
    $lines.Add('') | Out-Null
    $lines.Add('判定') | Out-Null
    $lines.Add($Verdict.Text) | Out-Null
    $lines.Add('') | Out-Null
    $lines.Add('ライセンス一覧') | Out-Null
    if ($Script:Products.Count -eq 0) {
        $lines.Add('（部分プロダクトキーを持つ Windows / Office ライセンスはありません）') | Out-Null
    }
    else {
        foreach ($product in $Script:Products) {
            $lines.Add(("- [{0}] {1}" -f $product.Family, $product.Name)) | Out-Null
            $lines.Add(("  チャネル: {0} / 状態: {1} / キー末尾: {2}" -f $product.Channel, $product.Status, $product.Partial)) | Out-Null
            $lines.Add(("  猶予: {0}" -f $product.Grace)) | Out-Null
        }
    }
    $lines.Add('') | Out-Null
    $lines.Add('検出項目') | Out-Null
    foreach ($finding in $Script:Findings) {
        $lines.Add(("[{0}] {1} / {2}" -f $finding.Severity, $finding.Category, $finding.Title)) | Out-Null
        $lines.Add(("  {0}" -f $finding.Detail)) | Out-Null
    }
    if ($Script:Limitations.Count -gt 0) {
        $lines.Add('') | Out-Null
        $lines.Add('確認しきれなかった項目') | Out-Null
        foreach ($item in $Script:Limitations) { $lines.Add("- $item") | Out-Null }
    }
    $lines.Add('') | Out-Null
    $lines.Add('この検査は読み取り専用です。ライセンスの修復やキーのインストールは行いません。') | Out-Null
    return ($lines -join "`r`n")
}

function Invoke-LicenseAudit {
if ($env:OS -ne 'Windows_NT') {
    [Console]::Error.WriteLine('この検査は対象のWindows PC上で実行してください。')
    return 3
}

$isAdmin = Test-IsAdmin
if (-not $isAdmin) {
    Add-Limitation -Text '管理者ではありません。ライセンスストア、一部のレジストリ、他ユーザーのPowerShell履歴は読めないことがあります。PowerShellを「管理者として実行」してから再実行してください。'
}

try {
    $state = Read-LicenseState
}
catch {
    [Console]::Error.WriteLine(("ライセンス情報を読めませんでした: {0}" -f $_.Exception.Message))
    return 3
}

Add-Limitation -Text 'HWID は成功すると GenuineTicket を削除します。TSforge の ZeroCID は、ライセンスストアに massgrave.dev を書かない経路があります。どちらも成功後の表示は、正規の恒久認証と同じです。'
$checks = @(
    { Add-ProductFindings -State $state },
    { Add-KmsFindings -State $state },
    { Add-TaskAndFileFindings },
    { Add-OhookFindings },
    { Add-StoreMarkerFindings },
    { Add-HistoryFindings },
    { Add-HostsFindings }
)
foreach ($check in $checks) {
    try {
        & $check
    }
    catch {
        Add-Limitation -Text ("検査の一部が失敗しました: {0}" -f $_.Exception.Message)
    }
}

$verdict = Get-Verdict
$report = Get-ReportText -Verdict $verdict -State $state

if (-not $ReportPath) {
    $ReportPath = Join-Path (Get-Location) 'LicenseAudit-Report.txt'
}
$utf8Bom = New-Object System.Text.UTF8Encoding $true
[System.IO.File]::WriteAllText($ReportPath, $report, $utf8Bom)

if ($Json) {
    $payload = [pscustomobject]@{
        Verdict     = $verdict
        Products    = $Script:Products
        Findings    = $Script:Findings
        Limitations = $Script:Limitations
        ReportPath  = (Resolve-Path -LiteralPath $ReportPath).Path
    }
    $payload | ConvertTo-Json -Depth 5
}
else {
    Write-Output $report
    Write-Output ''
    Write-Output ("レポートファイル: {0}" -f (Resolve-Path -LiteralPath $ReportPath).Path)
}

return $verdict.ExitCode
}

if ($MyInvocation.InvocationName -ne '.') {
    exit (Invoke-LicenseAudit)
}
