# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# Zero-dependency local HTTP server for the ABISA Dual-Scope web app on Windows.
# Uses built-in .NET TcpListener on 127.0.0.1 (no Python, Node, admin rights,
# or HTTP.sys URL ACL required) so Chrome/Edge Web Serial and Web Audio run in
# a Secure Context.

param(
    [int]$Port = 8765,
    [switch]$NoOpen
)

$ErrorActionPreference = "Stop"
$Root = (Resolve-Path $PSScriptRoot).Path
$RootPrefix = $Root.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar

$MimeTypes = @{
    ".html" = "text/html; charset=utf-8"
    ".css"  = "text/css; charset=utf-8"
    ".js"   = "application/javascript; charset=utf-8"
    ".json" = "application/json; charset=utf-8"
    ".svg"  = "image/svg+xml"
    ".png"  = "image/png"
    ".ico"  = "image/x-icon"
    ".txt"  = "text/plain; charset=utf-8"
    ".md"   = "text/markdown; charset=utf-8"
}

$Listener = $null
for ($tryPort = $Port; $tryPort -lt ($Port + 20); $tryPort++) {
    try {
        $cand = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $tryPort)
        $cand.Start()
        $Listener = $cand
        $Port = $tryPort
        break
    } catch {
        # Port in use; try the next one.
    }
}

if ($null -eq $Listener) {
    Write-Error "Could not bind any local loopback port starting at $Port."
    exit 1
}

$Url = "http://127.0.0.1:$Port/"
Write-Host ""
Write-Host "  ABISA Dual-Scope serving $Root" -ForegroundColor Cyan
Write-Host "  Open in Chrome or Edge: $Url" -ForegroundColor Green
Write-Host "  Press Ctrl+C in this window to stop." -ForegroundColor DarkGray
Write-Host ""

if (-not $NoOpen) {
    $ChromePaths = @(
        "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
        "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
        "$env:LocalAppData\Google\Chrome\Application\chrome.exe",
        "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
        "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
    )
    $Browser = $ChromePaths | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($Browser) {
        Start-Process -FilePath $Browser -ArgumentList $Url
    } else {
        Start-Process $Url
    }
}

function Send-Response {
    param(
        [System.Net.Sockets.NetworkStream]$Stream,
        [int]$StatusCode,
        [string]$StatusText,
        [string]$ContentType,
        [byte[]]$Body,
        [long]$ContentLength = -1
    )
    $len = if ($ContentLength -ge 0) { $ContentLength } else { $Body.Length }
    $headerText = "HTTP/1.1 $StatusCode $StatusText`r`n" +
                  "Content-Type: $ContentType`r`n" +
                  "Content-Length: $len`r`n" +
                  "Cache-Control: no-store`r`n" +
                  "Connection: close`r`n`r`n"
    $headerBytes = [System.Text.Encoding]::ASCII.GetBytes($headerText)
    $Stream.Write($headerBytes, 0, $headerBytes.Length)
    if ($Body.Length -gt 0) {
        $Stream.Write($Body, 0, $Body.Length)
    }
    $Stream.Flush()
}

try {
    while ($true) {
        if (-not $Listener.Pending()) {
            Start-Sleep -Milliseconds 25
            continue
        }
        $Client = $Listener.AcceptTcpClient()
        $Reader = $null
        try {
            $Client.ReceiveTimeout = 2000
            $Stream = $Client.GetStream()
            $Reader = New-Object System.IO.StreamReader($Stream, [System.Text.Encoding]::ASCII, $false, 4096, $true)
            $RequestLine = $Reader.ReadLine()
            if ([string]::IsNullOrWhiteSpace($RequestLine)) {
                continue
            }
            # Drain remaining request headers.
            while ($true) {
                $h = $Reader.ReadLine()
                if ([string]::IsNullOrEmpty($h)) { break }
            }

            $Parts = $RequestLine.Split(" ")
            $Method = if ($Parts.Length -ge 1) { $Parts[0] } else { "GET" }
            $RawTarget = if ($Parts.Length -ge 2) { $Parts[1] } else { "/" }
            if ($Method -ne "GET" -and $Method -ne "HEAD") {
                Send-Response -Stream $Stream -StatusCode 405 -StatusText "Method Not Allowed" `
                    -ContentType "text/plain" -Body ([System.Text.Encoding]::UTF8.GetBytes("Method Not Allowed"))
                continue
            }

            $PathPart = ($RawTarget -split "\?")[0]
            $PathPart = [System.Uri]::UnescapeDataString($PathPart)
            if ($PathPart -eq "/" -or [string]::IsNullOrEmpty($PathPart)) {
                $PathPart = "/index.html"
            }

            $RelPath = $PathPart.TrimStart("/") -replace "/", "\"
            $FullPath = [System.IO.Path]::GetFullPath((Join-Path $Root $RelPath))

            if (-not $FullPath.StartsWith($RootPrefix, [System.StringComparison]::OrdinalIgnoreCase) -or -not (Test-Path -LiteralPath $FullPath -PathType Leaf)) {
                Send-Response -Stream $Stream -StatusCode 404 -StatusText "Not Found" `
                    -ContentType "text/plain" -Body ([System.Text.Encoding]::UTF8.GetBytes("Not Found"))
                continue
            }

            $Ext = [System.IO.Path]::GetExtension($FullPath).ToLowerInvariant()
            $ContentType = if ($MimeTypes.ContainsKey($Ext)) { $MimeTypes[$Ext] } else { "application/octet-stream" }
            if ($Method -eq "HEAD") {
                $FileLen = (Get-Item -LiteralPath $FullPath).Length
                Send-Response -Stream $Stream -StatusCode 200 -StatusText "OK" -ContentType $ContentType -Body ([byte[]]@()) -ContentLength $FileLen
            } else {
                $Body = [System.IO.File]::ReadAllBytes($FullPath)
                Send-Response -Stream $Stream -StatusCode 200 -StatusText "OK" -ContentType $ContentType -Body $Body
            }
        } catch {
            # Ignore client disconnect / aborted request.
        } finally {
            if ($null -ne $Reader) {
                $Reader.Dispose()
            }
            $Client.Close()
        }
    }
} finally {
    $Listener.Stop()
}
