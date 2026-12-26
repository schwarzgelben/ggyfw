#requires -Version 5.1
# po1fw - GGY (咕咕云) 防火墙自动加白与流量查询 (Windows)
# 用法: powershell -File po1fw.ps1 -Tokens "token1,token2" [-Slot "0"]
param(
    [string]$Tokens = $env:PO1FW_TOKENS,
    [string]$TrafficTokens = $env:PO1FW_TRAFFIC_TOKENS,
    [string]$Slot = $env:PO1FW_SLOT,
    [string]$ApiBase = "https://www.guguyun.com/cany_tencentecs/firewall/whitelist",
    [string]$TrafficApiBase = "https://www.guguyun.com/cany_tencentecs/traffic/query",
    [string]$UaMode = $env:PO1FW_UA,
    [int]$DelaySeconds = 0,
    [string]$ConfPath = (Join-Path $env:ProgramData "po1fw\po1fw.conf"),
    [string]$LogPath = (Join-Path $env:ProgramData "po1fw\po1fw.log"),
    [switch]$Status,
    [switch]$Traffic
)

$ErrorActionPreference = "Stop"

function Write-Po1fwLog {
    param([string]$Message)
    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $line = "[po1fw $ts] $Message"
    Write-Host $line
    if ($LogPath) {
        try {
            $logDir = Split-Path -Parent $LogPath
            if ($logDir -and -not (Test-Path $logDir)) {
                New-Item -ItemType Directory -Force -Path $logDir | Out-Null
            }
            if ((Test-Path $LogPath) -and ((Get-Item $LogPath).Length -gt 524288)) {
                $tail = Get-Content -LiteralPath $LogPath -Tail 200 -Encoding UTF8
                Set-Content -LiteralPath $LogPath -Value $tail -Encoding UTF8
            }
            Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8
        } catch {}
    }
}

function Read-Po1fwConf {
    param([string]$Path)
    $result = @{
        Tokens = ""
        TrafficTokens = ""
        Slot = ""
        UaMode = ""
    }
    if (-not (Test-Path $Path)) { return $result }
    $tokItems = [System.Collections.Generic.List[string]]::new()
    foreach ($rawLine in (Get-Content -LiteralPath $Path -Encoding UTF8)) {
        $line = $rawLine.Trim()
        if (-not $line -or $line.StartsWith("#")) { continue }
        if ($line -match '^PO1FW_TOKENS\s*=\s*(.+)$') {
            $val = $Matches[1].Trim().Trim('"').Trim("'")
            if ($val) { $tokItems.Add($val) }
        } elseif ($line -match '^PO1FW_TRAFFIC_TOKENS\s*=\s*(.+)$') {
            $val = $Matches[1].Trim().Trim('"').Trim("'")
            if ($val) { $result.TrafficTokens = $val }
        } elseif ($line -match '^PO1FW_SLOT\s*=\s*(.+)$') {
            $val = $Matches[1].Trim().Trim('"').Trim("'")
            if ($val) { $result.Slot = $val }
        } elseif ($line -match '^PO1FW_UA\s*=\s*(.+)$') {
            $val = $Matches[1].Trim().Trim('"').Trim("'")
            if ($val) { $result.UaMode = $val }
        } elseif ($line -match '^https?://' -or $line -notmatch '=') {
            $tokItems.Add($line)
        }
    }
    $result.Tokens = ($tokItems -join ",")
    return $result
}

function Get-GgyToken {
    param([string]$InputStr)
    $s = $InputStr.Trim()
    if ($s -match '[?&]token=([^&#\s]+)') {
        return [System.Uri]::UnescapeDataString($matches[1])
    }
    if ($s -match '^https?://') {
        return ""
    }
    return $s
}

function Invoke-HttpGetOnce {
    param(
        [string]$Url,
        [string]$UserAgent,
        [string]$Accept,
        [int]$TimeoutSec = 20
    )

    $curlCmd = Get-Command "curl.exe" -ErrorAction SilentlyContinue
    if ($curlCmd) {
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $out = & $curlCmd.Source -4 --noproxy "*" -sS --connect-timeout 10 -m $TimeoutSec -H "Accept: $Accept" -A $UserAgent -w "`n%{http_code}" -X GET $Url 2>&1
            $rc = $LASTEXITCODE
            $lines = @($out | ForEach-Object { [string]$_ })
            $httpCode = if ($lines.Count -ge 1) { $lines[-1].Trim() } else { "" }
            $body = if ($lines.Count -gt 1) { ($lines[0..($lines.Count - 2)] -join "`n") } else { "" }
            return [PSCustomObject]@{
                ExitCode = $rc
                HttpCode = $httpCode
                Body     = $body
            }
        } catch {
            return [PSCustomObject]@{
                ExitCode = 1
                HttpCode = "000"
                Body     = $_.Exception.Message
            }
        } finally {
            $ErrorActionPreference = $prevEap
        }
    }

    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor 3072
        $headers = @{
            "Accept" = $Accept
            "User-Agent" = $UserAgent
        }
        $resp = Invoke-WebRequest -UseBasicParsing -Method Get -Uri $Url -TimeoutSec $TimeoutSec -Headers $headers
        return [PSCustomObject]@{
            ExitCode = 0
            HttpCode = [string][int]$resp.StatusCode
            Body     = [string]$resp.Content
        }
    } catch {
        return [PSCustomObject]@{
            ExitCode = 1
            HttpCode = "000"
            Body     = $_.Exception.Message
        }
    }
}

function Invoke-ApiWithRetry {
    param(
        [string]$Url,
        [string]$UserAgent,
        [string]$Accept,
        [int]$TimeoutSec = 20,
        [int]$MaxAttempts = 3
    )

    $lastRes = $null
    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        $res = Invoke-HttpGetOnce -Url $Url -UserAgent $UserAgent -Accept $Accept -TimeoutSec $TimeoutSec
        $lastRes = $res
        if ($res.ExitCode -eq 0 -and $res.HttpCode -eq "200") {
            try {
                $json = $res.Body | ConvertFrom-Json
                if ($null -ne $json -and $null -ne $json.status) {
                    return [PSCustomObject]@{
                        Ok       = $true
                        Json     = $json
                        HttpCode = $res.HttpCode
                        Body     = $res.Body
                    }
                }
            } catch {}
        }

        $retryable = ($res.ExitCode -ne 0) -or ($res.HttpCode -eq "429") -or ($res.HttpCode -match '^5\d\d$') -or ($res.HttpCode -eq "000") -or ($res.HttpCode -eq "") -or ($res.HttpCode -eq "200")
        if ($attempt -lt $MaxAttempts -and $retryable) {
            Start-Sleep -Seconds 2
            continue
        }
        break
    }

    return [PSCustomObject]@{
        Ok       = $false
        Json     = $null
        HttpCode = if ($lastRes) { $lastRes.HttpCode } else { "000" }
        Body     = if ($lastRes) { $lastRes.Body } else { "" }
    }
}

# 单实例互斥锁，防止短时间切网事件并发堆积
$createdNew = $false
$mutex = New-Object System.Threading.Mutex($true, "Global\po1fw_mutex", [ref]$createdNew)
if (-not $createdNew) {
    exit 0
}

try {
    if ($DelaySeconds -gt 0) {
        Start-Sleep -Seconds $DelaySeconds
    }

    $conf = Read-Po1fwConf -Path $ConfPath
    if (-not $Tokens) { $Tokens = $conf.Tokens }
    if (-not $TrafficTokens) { $TrafficTokens = $conf.TrafficTokens }
    if (-not $Slot) { $Slot = $conf.Slot }
    if (-not $UaMode) { $UaMode = $conf.UaMode }
    if (-not $UaMode) { $UaMode = "mobile" }

    if (-not $Tokens -and $TrafficTokens) {
        $Tokens = $TrafficTokens
    }
    if (-not $Tokens) {
        Write-Error "未配置 token。用 -Tokens 参数或写入 $ConfPath"
        exit 1
    }

    if ($Status -and (Test-Path $LogPath)) {
        Write-Host "[po1fw] 最近日志 ($LogPath):"
        Get-Content -LiteralPath $LogPath -Tail 5 -Encoding UTF8 | ForEach-Object { Write-Host "  $_" }
    }

    # 强制 TLS1.2+
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor 3072

    $userAgent = if ($UaMode.ToLower() -eq "pc") {
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    } else {
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1"
    }
    $trafficUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

    # 智能识别与区分白名单 Token 和独立流量 Token
    $wlList = [System.Collections.Generic.List[string]]::new()
    $tfList = [System.Collections.Generic.List[string]]::new()
    foreach ($item in @($Tokens -split '[,，、;|\r\n\s]+' | Where-Object { $_ -ne "" })) {
        $t = Get-GgyToken -InputStr $item
        if (-not $t) { continue }
        if ($t -match '^ctecstr_') {
            $tfList.Add($t)
        } else {
            $wlList.Add($t)
        }
    }

    if ($wlList.Count -gt 0 -and $tfList.Count -gt 0) {
        $targetEntries = @($wlList)
        if (-not $TrafficTokens) {
            $TrafficTokens = $tfList -join ','
        }
    } elseif ($wlList.Count -eq 0 -and $tfList.Count -gt 0) {
        $targetEntries = @($tfList)
        $Traffic = $true
    } else {
        $targetEntries = @($wlList)
    }

    $fail = $false
    $idx = 0
    foreach ($entry in $targetEntries) {
        $idx++
        $tok = Get-GgyToken -InputStr $entry
        if (-not $tok) { continue }

        # 槽位处理（仅白名单 Token 处理槽位）
        if ($tok -notmatch '@' -and $Slot -and $tok -notmatch '^ctecstr_') {
            $tok = "$tok@$Slot"
        }

        $baseTok = $tok -replace '@.*$', ''
        $short = $baseTok.Substring(0, [Math]::Min(12, $baseTok.Length))
        $slotHint = if ($tok -match '@(.*)$') { " @$($matches[1])" } else { "" }

        if (-not $Traffic) {
            $url = "$ApiBase`?token=$tok"
            $apiCall = Invoke-ApiWithRetry -Url $url -UserAgent $userAgent -Accept "application/json" -TimeoutSec 20 -MaxAttempts 3
            if ($apiCall.Ok) {
                $res = $apiCall.Json
                $resStatus = $res.status
                $msg = $res.msg
                if ($resStatus -eq 200) {
                    $ipNote = ""
                    if ($res.data -is [PSCustomObject]) {
                        if ($res.data.cidr) { $ipNote += " IP=$($res.data.cidr)" }
                        if ($res.data.removed_cidr) { $ipNote += " (顶替 $($res.data.removed_cidr))" }
                    }
                    Write-Po1fwLog "#$idx [$short…$slotHint] ✅ 加白成功: $msg$ipNote"
                } else {
                    Write-Po1fwLog "#$idx [$short…] ❌ 加白失败 (status=$resStatus): $msg"
                    $fail = $true
                }
            } else {
                Write-Po1fwLog "#$idx [$short…] ❌ 请求异常 (http=$($apiCall.HttpCode)): $($apiCall.Body)"
                $fail = $true
            }
        }

        # 查询流量信息（使用纯净 baseTok 或独立指定 TrafficTokens）
        $targetTrafficTok = $baseTok -replace '[@%].*$', ''
        if ($TrafficTokens) {
            $tList = @($TrafficTokens -split '[,，、;|\r\n\s]+' | Where-Object { $_ -ne "" })
            if ($tList.Count -ge $idx) {
                $rawT = Get-GgyToken -InputStr $tList[$idx - 1]
                $targetTrafficTok = $rawT -replace '[@%].*$', ''
            } elseif ($tList.Count -eq 1) {
                $rawT = Get-GgyToken -InputStr $tList[0]
                $targetTrafficTok = $rawT -replace '[@%].*$', ''
            }
        }
        $tUrl = "$TrafficApiBase`?token=$targetTrafficTok"
        $tCall = Invoke-ApiWithRetry -Url $tUrl -UserAgent $trafficUserAgent -Accept "application/json, text/plain, */*" -TimeoutSec 15 -MaxAttempts 2
        if ($tCall.Ok) {
            $tRes = $tCall.Json
            if ($tRes.status -eq 200 -and $tRes.data) {
                $d = $tRes.data
                $unit = if ($d.unit) { ([string]$d.unit).ToUpper() } else { "KB" }
                $factor = if ($unit -eq "B") { 1073741824 } elseif ($unit -eq "MB") { 1024 } else { 1048576 }

                $uGb = if ($null -ne $d.used_gb) { [math]::Round([double]$d.used_gb, 2) } elseif ($null -ne $d.used_transfer) { [math]::Round([double]$d.used_transfer / $factor, 2) } else { $null }
                $totGb = if ($null -ne $d.total_gb) { [math]::Round([double]$d.total_gb, 1) } elseif ($null -ne $d.total_transfer) { [math]::Round([double]$d.total_transfer / $factor, 1) } else { $null }
                $remGb = if ($null -ne $d.remaining_gb) { [math]::Round([double]$d.remaining_gb, 1) } elseif ($null -ne $d.remaining_transfer) { [math]::Round([double]$d.remaining_transfer / $factor, 1) } else { $null }
                $rst = if ($d.reset_time) { $d.reset_time } elseif ($d.reset_date) { $d.reset_date } else { $null }
                $rstInfo = if ($rst) { " · 重置: $rst" } else { "" }

                if ($null -ne $uGb -and ($null -ne $totGb -or $d.unlimited -eq $true)) {
                    $totStr = if ($d.unlimited -eq $true) { "无限" } else { "${totGb} GB" }
                    $pct = if ($totGb -and $totGb -gt 0 -and $d.unlimited -ne $true) { " (" + [math]::Round(($uGb / $totGb) * 100, 1) + "%)" } else { "" }
                    $remStr = if ($null -ne $remGb -and $d.unlimited -ne $true) { " · 余 ${remGb} GB" } else { "" }
                    Write-Po1fwLog "#$idx [$short…] 📊 流量: ${uGb} GB / ${totStr}${pct}${remStr}${rstInfo}"
                } else {
                    $u = if ($d.used) { $d.used } else { $d.traffic_used }
                    $tot = if ($d.total) { $d.total } else { $d.traffic_total }
                    if ($u -and $tot) {
                        Write-Po1fwLog "#$idx [$short…] 📊 流量: $u / $tot$rstInfo"
                    }
                }
            } elseif ($Traffic) {
                $errMsg = if ($tRes.msg) { $tRes.msg } else { "接口状态 $($tRes.status)" }
                Write-Po1fwLog "#$idx [$short…] ❌ 流量查询失败: $errMsg"
                $fail = $true
            }
        } elseif ($Traffic) {
            Write-Po1fwLog "#$idx [$short…] ❌ 流量查询异常 (http=$($tCall.HttpCode)): $($tCall.Body)"
            $fail = $true
        }
    }
    if ($fail) { exit 1 }
} finally {
    try { $mutex.ReleaseMutex() } catch {}
    $mutex.Dispose()
}
