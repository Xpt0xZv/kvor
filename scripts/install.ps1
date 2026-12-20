[CmdletBinding()]
param(
  [string]$Version = 'latest',
  [string]$InstallDir = '',
  [switch]$AddToPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$Repo = 'Xpt0xZv/kvor'
$TagPattern = '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
  if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
    throw 'LOCALAPPDATA is unset; pass -InstallDir explicitly.'
  }
  $InstallDir = Join-Path $env:LOCALAPPDATA 'kvor\bin'
}

function Test-CleanInstallDir {
  param([string]$PathValue)
  if ([string]::IsNullOrWhiteSpace($PathValue)) {
    throw 'InstallDir must not be empty.'
  }
  if ($PathValue -match '[\x00-\x1F\x7F]') {
    throw 'InstallDir contains control characters.'
  }
  if ($PathValue.StartsWith('\\') -or $PathValue.StartsWith('//')) {
    throw 'InstallDir must not be a UNC path.'
  }
  if (-not [System.IO.Path]::IsPathRooted($PathValue) -or $PathValue -notmatch '^[A-Za-z]:\\') {
    throw 'InstallDir must be an absolute drive-letter path (e.g. C:\path\to\bin).'
  }
  $segments = $PathValue -split '[\\/]'
  if ($segments -contains '.' -or $segments -contains '..') {
    throw 'InstallDir must not contain "." or ".." segments.'
  }
}

function Get-WindowsTargetTriple {
  $arch = $null
  try {
    $riType = [Type]::GetType('System.Runtime.InteropServices.RuntimeInformation', $false)
    if ($null -ne $riType) {
      $prop = $riType.GetProperty('OSArchitecture')
      if ($null -ne $prop) {
        $arch = [string]$prop.GetValue($null, $null)
      }
    }
  } catch {
    $arch = $null
  }
  if ([string]::IsNullOrWhiteSpace($arch)) {
    if (-not [string]::IsNullOrWhiteSpace($env:PROCESSOR_ARCHITEW6432)) {
      $arch = $env:PROCESSOR_ARCHITEW6432
    } else {
      $arch = $env:PROCESSOR_ARCHITECTURE
    }
  }
  switch ($arch.ToUpperInvariant()) {
    'ARM64' { return 'aarch64-pc-windows-msvc' }
    'X64' { return 'x86_64-pc-windows-msvc' }
    'AMD64' { return 'x86_64-pc-windows-msvc' }
    default { throw "Unsupported Windows architecture: $arch" }
  }
}

function Resolve-LatestTag {
  $latestUrl = "https://github.com/$Repo/releases/latest"
  $req = [System.Net.HttpWebRequest]::Create($latestUrl)
  $req.Method = 'HEAD'
  $req.AllowAutoRedirect = $false
  $req.Timeout = 30000
  $resp = $null
  try {
    try {
      $resp = [System.Net.HttpWebResponse]$req.GetResponse()
    } catch [System.Net.WebException] {
      $resp = [System.Net.HttpWebResponse]$_.Exception.Response
      if ($null -eq $resp) {
        throw
      }
    }
    $status = [int]$resp.StatusCode
    if ($status -notin @(301, 302, 303, 307, 308)) {
      throw "Unexpected HTTP status resolving latest release: $status"
    }
    $location = $resp.Headers['Location']
    if ([string]::IsNullOrWhiteSpace($location)) {
      throw 'GitHub releases/latest redirect did not include a Location header.'
    }
    if ($location -notmatch '^https://github\.com/[^/]+/[^/]+/releases/tag/([^/?#]+)$') {
      throw "Unexpected redirect target: $location"
    }
    return $Matches[1]
  } finally {
    if ($null -ne $resp) {
      $resp.Close()
    }
  }
}

function Invoke-HttpsDownload {
  param(
    [string]$Url,
    [string]$OutFile
  )
  $maxRedirects = 5
  $maxBytes = 262144000L
  $currentUrl = $Url
  $prevProgress = $ProgressPreference
  $ProgressPreference = 'SilentlyContinue'
  try {
    for ($hop = 0; $hop -le $maxRedirects; $hop++) {
      if (-not $currentUrl.StartsWith('https://', [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing non-HTTPS URL: $currentUrl"
      }
      $req = [System.Net.HttpWebRequest]::Create($currentUrl)
      $req.Method = 'GET'
      $req.AllowAutoRedirect = $false
      $req.Timeout = 180000
      $req.ReadWriteTimeout = 180000
      $resp = $null
      try {
        try {
          $resp = [System.Net.HttpWebResponse]$req.GetResponse()
        } catch [System.Net.WebException] {
          $resp = [System.Net.HttpWebResponse]$_.Exception.Response
          if ($null -eq $resp) {
            throw
          }
        }
        $status = [int]$resp.StatusCode
        if ($status -in @(301, 302, 303, 307, 308)) {
          if ($hop -ge $maxRedirects) {
            throw "Exceeded maximum HTTPS redirects ($maxRedirects)."
          }
          $location = $resp.Headers['Location']
          if ([string]::IsNullOrWhiteSpace($location)) {
            throw "HTTP $status redirect missing Location header."
          }
          $nextUri = [System.Uri]::new([System.Uri]$currentUrl, $location)
          if ($nextUri.Scheme -ne 'https') {
            throw "Refusing HTTPS downgrade redirect to scheme: $($nextUri.Scheme)"
          }
          $currentUrl = $nextUri.AbsoluteUri
          continue
        }
        if ($status -lt 200 -or $status -ge 300) {
          throw "HTTPS download failed with HTTP status $status."
        }
        $inStream = $resp.GetResponseStream()
        $outStream = [System.IO.File]::Open($OutFile, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try {
          $buf = New-Object byte[] 65536
          $total = 0L
          while (($read = $inStream.Read($buf, 0, $buf.Length)) -gt 0) {
            $total += $read
            if ($total -gt $maxBytes) {
              throw "Download exceeded maximum allowed size ($maxBytes bytes)."
            }
            $outStream.Write($buf, 0, $read)
          }
          $outStream.Flush()
        } catch {
          $outStream.Close()
          Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
          throw
        } finally {
          $outStream.Dispose()
          $inStream.Dispose()
        }
        return
      } finally {
        if ($null -ne $resp) {
          $resp.Close()
        }
      }
    }
  } finally {
    $ProgressPreference = $prevProgress
  }
}

function Get-ExpectedSha256 {
  param(
    [string]$SumsPath,
    [string]$ArchiveName
  )
  $matched = @()
  foreach ($line in Get-Content -LiteralPath $SumsPath) {
    $trimmed = $line.Trim()
    if ([string]::IsNullOrEmpty($trimmed)) {
      continue
    }
    $parts = $trimmed -split '\s+'
    if ($parts.Count -ge 2 -and ($parts[1] -eq $ArchiveName -or $parts[1] -eq "*$ArchiveName")) {
      $matched += $parts[0].ToLowerInvariant()
    }
  }
  if ($matched.Count -ne 1) {
    throw "Expected exactly 1 SHA256SUMS entry for $ArchiveName, found $($matched.Count)."
  }
  if ($matched[0] -notmatch '^[0-9a-f]{64}$') {
    throw "Invalid SHA-256 digest in SHA256SUMS for $ArchiveName."
  }
  return $matched[0]
}

function Assert-NotReparsePoint {
  param([string]$PathValue)
  $item = Get-Item -LiteralPath $PathValue -Force
  if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw "Refusing symlink/junction path: $PathValue"
  }
}

Test-CleanInstallDir -PathValue $InstallDir
$Target = Get-WindowsTargetTriple

if ([string]::IsNullOrWhiteSpace($Version) -or $Version -eq 'latest') {
  $Tag = Resolve-LatestTag
} else {
  $Tag = $Version
}
if ($Tag -cnotmatch $TagPattern) {
  throw "Release tag does not match vMAJOR.MINOR.PATCH[-prerelease]: $Tag"
}

$Archive = "kvor-$Tag-$Target.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("kvor-install-$PID-" + [System.Guid]::NewGuid().ToString('N'))
$Staged = $null

try {
  New-Item -ItemType Directory -Path $TempDir -Force | Out-Null
  $ArchivePath = Join-Path $TempDir $Archive
  $SumsPath = Join-Path $TempDir 'SHA256SUMS'
  $ExtractDir = Join-Path $TempDir 'extract'

  Write-Host "kvor-install: downloading $Tag ($Target)"
  Invoke-HttpsDownload -Url "$BaseUrl/$Archive" -OutFile $ArchivePath
  Invoke-HttpsDownload -Url "$BaseUrl/SHA256SUMS" -OutFile $SumsPath

  $ExpectedSha = Get-ExpectedSha256 -SumsPath $SumsPath -ArchiveName $Archive
  $ActualSha = (Get-FileHash -LiteralPath $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($ActualSha -ne $ExpectedSha) {
    throw "SHA-256 verification failed (expected $ExpectedSha, got $ActualSha)."
  }

  Add-Type -AssemblyName System.IO.Compression.FileSystem
  New-Item -ItemType Directory -Path $ExtractDir -Force | Out-Null
  $ExtractRoot = [System.IO.Path]::GetFullPath($ExtractDir)
  if (-not $ExtractRoot.EndsWith('\')) {
    $ExtractRoot = "$ExtractRoot\"
  }

  $zip = [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
  try {
    $kvorEntry = $null
    foreach ($entry in $zip.Entries) {
      $fullName = $entry.FullName
      if ($fullName.StartsWith('/') -or $fullName.StartsWith('\') -or $fullName.Contains(':')) {
        throw "Unsafe archive entry rejected: $fullName"
      }
      if (($fullName -split '[\\/]') -contains '..') {
        throw "Path traversal archive entry rejected: $fullName"
      }
      $resolved = [System.IO.Path]::GetFullPath((Join-Path $ExtractDir $fullName))
      if (-not $resolved.StartsWith($ExtractRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Archive entry escapes extraction root: $fullName"
      }
      $leaf = [System.IO.Path]::GetFileName($fullName)
      if ($leaf -eq 'kvor.exe' -and -not $fullName.EndsWith('/') -and -not $fullName.EndsWith('\')) {
        $depth = ($fullName -split '[\\/]').Count
        if ($depth -gt 2) {
          throw "Unexpected archive depth for kvor.exe: $fullName"
        }
        if ($null -ne $kvorEntry) {
          throw 'Archive contains multiple kvor.exe entries.'
        }
        $kvorEntry = $entry
      }
    }
    if ($null -eq $kvorEntry) {
      throw 'kvor.exe not found in verified release archive.'
    }
    $ExtractedExe = Join-Path $ExtractDir 'kvor.exe'
    [System.IO.Compression.ZipFileExtensions]::ExtractToFile($kvorEntry, $ExtractedExe, $false)
  } finally {
    $zip.Dispose()
  }

  if (Test-Path -LiteralPath $InstallDir) {
    Assert-NotReparsePoint -PathValue $InstallDir
  } else {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
  }

  $Dest = Join-Path $InstallDir 'kvor.exe'
  if (Test-Path -LiteralPath $Dest) {
    Assert-NotReparsePoint -PathValue $Dest
  }
  $Staged = Join-Path $InstallDir ('.kvor.tmp.' + [System.Guid]::NewGuid().ToString('N') + '.exe')
  Copy-Item -LiteralPath $ExtractedExe -Destination $Staged -Force
  Move-Item -LiteralPath $Staged -Destination $Dest -Force
  $Staged = $null

  Write-Host "kvor-install: installed $Dest ($Tag)"

  $normalizedInstall = $InstallDir.TrimEnd('\')
  if ($AddToPath) {
    $currentUserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $entries = @()
    if (-not [string]::IsNullOrWhiteSpace($currentUserPath)) {
      $entries = @($currentUserPath -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    }
    $alreadyPresent = $false
    foreach ($p in $entries) {
      if ($p.Trim().TrimEnd('\').Equals($normalizedInstall, [System.StringComparison]::OrdinalIgnoreCase)) {
        $alreadyPresent = $true
        break
      }
    }
    if (-not $alreadyPresent) {
      $newPath = ($entries + $normalizedInstall) -join ';'
      [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
      Write-Host "kvor-install: added $normalizedInstall to User PATH (restart your terminal to apply)."
    } else {
      Write-Host "kvor-install: $normalizedInstall is already in User PATH."
    }
  } else {
    $sessionEntries = @($env:Path -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $inSession = $false
    foreach ($p in $sessionEntries) {
      if ($p.Trim().TrimEnd('\').Equals($normalizedInstall, [System.StringComparison]::OrdinalIgnoreCase)) {
        $inSession = $true
        break
      }
    }
    if (-not $inSession) {
      Write-Host "kvor-install: add $normalizedInstall to your PATH, or re-run with -AddToPath."
    }
  }
} finally {
  if ($null -ne $Staged -and (Test-Path -LiteralPath $Staged)) {
    Remove-Item -LiteralPath $Staged -Force -ErrorAction SilentlyContinue
  }
  if (Test-Path -LiteralPath $TempDir) {
    Remove-Item -LiteralPath $TempDir -Recurse -Force -ErrorAction SilentlyContinue
  }
}
