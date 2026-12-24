# Installs the newest websentinel for Windows, so that it runs from any terminal.
#   irm https://raw.githubusercontent.com/Brutus1066/websentinel-kindware/main/install.ps1 | iex
# It goes to %LOCALAPPDATA%\Programs\websentinel, which is added to your PATH.
# No administrator rights needed. Run it again to update.

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$ProgressPreference = 'SilentlyContinue'

& {
    $repo = 'Brutus1066/websentinel-kindware'
    $dir = Join-Path $env:LOCALAPPDATA 'Programs\websentinel'

    # GitHub's page for the newest release redirects to its tag. Unlike the
    # API, it has no hourly limit for computers without a login.
    $request = [Net.HttpWebRequest]::Create("https://github.com/$repo/releases/latest")
    $request.AllowAutoRedirect = $false
    $request.Method = 'HEAD'
    $request.UserAgent = 'kindware-installer'
    $response = $request.GetResponse()
    try { $tag = ([string]$response.Headers['Location']).Split('/')[-1] } finally { $response.Close() }
    if ($tag -notmatch '^v\d+\.\d+\.\d+$') { throw 'Could not find the newest release.' }
    # There is an x64 build only; Windows on ARM runs it too.
    if (-not [Environment]::Is64BitOperatingSystem) { throw 'This installer needs 64-bit Windows.' }
    $file = "websentinel-$tag-windows-x64.zip"
    $base = "https://github.com/$repo/releases/download/$tag"

    $temp = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
    New-Item -ItemType Directory $temp | Out-Null
    try {
        Write-Host "Downloading websentinel $tag"
        $zip = Join-Path $temp $file
        Invoke-WebRequest "$base/$file" -OutFile $zip -UseBasicParsing
        $sumsFile = Join-Path $temp 'SHA256SUMS.txt'
        Invoke-WebRequest "$base/SHA256SUMS.txt" -OutFile $sumsFile -UseBasicParsing
        $sums = Get-Content $sumsFile

        $line = $sums | Where-Object { $_ -match "\s\*?$([regex]::Escape($file))\s*$" }
        if (-not $line) { throw "SHA256SUMS.txt does not list $file" }
        $expected = ($line -split '\s+')[0].ToLower()
        # Not Get-FileHash: Windows PowerShell started from PowerShell 7 does not find it.
        $sha = [Security.Cryptography.SHA256]::Create()
        $actual = [BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($zip))).Replace('-', '').ToLower()
        if ($actual -ne $expected) { throw "The download is damaged: its SHA-256 does not match." }

        Expand-Archive $zip -DestinationPath $temp
        $exe = Get-ChildItem $temp -Recurse -Filter websentinel.exe | Select-Object -First 1
        if (-not $exe) { throw "websentinel.exe is not in $file" }
        New-Item -ItemType Directory -Force $dir | Out-Null
        Copy-Item $exe.FullName (Join-Path $dir 'websentinel.exe') -Force
    }
    finally {
        Remove-Item $temp -Recurse -Force -ErrorAction SilentlyContinue
    }

    # Read and write the raw value, so that entries such as %USERPROFILE%\bin
    # stay as they are instead of being saved expanded.
    $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
    try {
        $raw = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
        $parts = @($raw -split ';' | Where-Object { $_ })
        $expanded = @($parts | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') })
        if ($expanded -notcontains $dir) {
            $key.SetValue('Path', (($parts + $dir) -join ';'), [Microsoft.Win32.RegistryValueKind]::ExpandString)
            # Tells Windows the environment changed, so new terminals see it.
            [Environment]::SetEnvironmentVariable('KINDWARE_INSTALL', $null, 'User')
            Write-Host "Added $dir to your PATH."
        }
    }
    finally {
        $key.Close()
    }
    if (($env:Path -split ';') -notcontains $dir) { $env:Path += ";$dir" }

    Write-Host "Installed $(& (Join-Path $dir 'websentinel.exe') --version) in $dir"
    Write-Host 'Try: websentinel   (other terminals pick up PATH when reopened)'
}
