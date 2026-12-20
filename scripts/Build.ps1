param([string]$Iscc)
$ErrorActionPreference = 'Stop'
function Confirm-BuildStep([string]$Step) {
    if($LASTEXITCODE -ne 0){throw "$Step failed with exit code $LASTEXITCODE"}
}
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    if (!$Iscc) {
        $Iscc = @("$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",([Environment]::GetFolderPath('ProgramFilesX86')+'\Inno Setup 6\ISCC.exe')) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        if (!$Iscc) {throw 'Inno Setup 6 is required. Specify -Iscc.'}
    }
    Push-Location ui
    try {
        npm.cmd ci --no-fund --no-audit --prefer-offline
        Confirm-BuildStep 'npm ci'
        npm.cmd test
        Confirm-BuildStep 'TypeScript'
        npm.cmd run build
        Confirm-BuildStep 'UI'
    }finally{Pop-Location}
    dotnet restore tests --locked-mode
    Confirm-BuildStep 'test restore'
    dotnet run --project tests -c Release --no-restore
    Confirm-BuildStep 'offline tests'
    dotnet restore src/Sentinel.App -r win-x64 -p:SelfContained=true --locked-mode
    Confirm-BuildStep 'desktop restore'
    $publish = "$PWD\out\USB-Sentinel"
    if(Test-Path -LiteralPath $publish){throw 'Move the previous out/USB-Sentinel folder before building.'}
    dotnet publish src/Sentinel.App -c Release -r win-x64 --self-contained --no-restore -o $publish -p:DebugType=None -p:DebugSymbols=false
    Confirm-BuildStep 'publish'
    Copy-Item LICENSE,README.md,SECURITY.md,ui/THIRD-PARTY.txt -Destination $publish
    $notices=New-Item -ItemType Directory "$publish\Licenses"
    $paths = node.exe -e "const a = require('./src/Sentinel.App/obj/project.assets.json'); console.log(Object.keys(a.packageFolders)[0]); for (const s of Object.keys(a.libraries)) console.log(s); for(const d of Object.values(a.project.frameworks)[0].downloadDependencies) console.log(d.name + '/' + d.version.slice(1).split(',')[0]);"
    Confirm-BuildStep 'package metadata'
    $packages=$paths[0]
    foreach($name in 'microsoft.netcore.app.runtime.win-x64','microsoft.windowsdesktop.app.runtime.win-x64','microsoft.web.webview2','microsoft.data.sqlite.core','system.formats.cbor','system.security.cryptography.protecteddata'){
        $dep = $paths | Where-Object { $_ -like "$name/*" } | Select-Object -First 1
        if(!$dep) {continue}
        Get-ChildItem -LiteralPath (Join-Path $packages $dep) -File | Where-Object { $_.Name -match '^(LICENSE|THIRD-PARTY-NOTICES)' } | ForEach-Object {
            Copy-Item -LiteralPath $_.FullName -Destination "$notices\$name-$($_.Name)"
        }
    }
    if(Get-ChildItem -LiteralPath $publish -Recurse -File | Where-Object {$_.Name -match '\.(sys|inf|db|pdb)$|Google\.Apis|NativeLab|PortGate'}) {throw 'Unexpected release file'}
    $zip="$PWD\out\USB-Sentinel-1.0.0-Portable-x64.zip"
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($publish,$zip)
    & $Iscc /Q 'installer\USB-Sentinel.iss'
    Confirm-BuildStep 'ISCC'
    Get-FileHash $zip,"$PWD\out\USB-Sentinel-1.0.0-Setup-x64.exe" | ForEach-Object { $_.Hash+'  '+(Split-Path $_.Path -Leaf) } | Set-Content out/SHA256SUMS.txt -Encoding ASCII
}finally{Pop-Location}

