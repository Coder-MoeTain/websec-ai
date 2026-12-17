param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('bindings','calibrate','predict','score')]
    [string]$Phase,
    [Parameter(Mandatory=$true)]
    [string]$CustodyBundle,
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9_-]*\.json$')]
    [string]$OutputName,
    [switch]$Cuda,
    [string]$Image = 'websec-research-websec-gpu:latest'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$bundle = (Resolve-Path -LiteralPath $CustodyBundle).Path
if (-not (Test-Path -LiteralPath $bundle -PathType Container)) { throw 'CustodyBundle must be a directory.' }
if (-not $OutputName) { $OutputName = "$Phase.json" }
$outputPath = Join-Path $root 'reports\codebert_v22\independent_validation'
$separator = [IO.Path]::DirectorySeparatorChar
if (($outputPath + $separator).StartsWith($bundle.TrimEnd($separator) + $separator, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'The output directory must be outside the custodian bundle.'
}
if (Test-Path -LiteralPath (Join-Path $outputPath $OutputName)) { throw 'Refusing to overwrite an existing report.' }

$argsForDocker = @('run','--rm','--pull','never','--network','none','--cpus','8',
    '--env','HF_HUB_OFFLINE=1','--env','TRANSFORMERS_OFFLINE=1',
    '--mount',"type=bind,source=$root\src,target=/app/src,readonly",
    '--mount',"type=bind,source=$root\config,target=/app/config,readonly",
    '--mount',"type=bind,source=$root\models\base\codebert-base,target=/base,readonly",
    '--mount',"type=bind,source=$root\reports\codebert_v22,target=/study,readonly",
    '--mount',"type=bind,source=$bundle,target=/custody,readonly",
    '--mount',"type=bind,source=$outputPath,target=/outputs")
foreach ($file in @('split_manifest.json','train.jsonl','validation.jsonl')) {
    $argsForDocker += @('--mount',"type=bind,source=$root\data\splits\$file,target=/inputs/$file,readonly")
}
if ($Cuda) { $argsForDocker += @('--gpus','all') }
$argsForDocker += @('--entrypoint','python',$Image,'-m','src.evaluation.codebert_v22_independent',$Phase,
    '--bundle','/custody','--study','/study','--inputs','/inputs','--base','/base','--output',"/outputs/$OutputName")
docker @argsForDocker
if ($LASTEXITCODE -ne 0) { throw "CodeBERT V2.2 $Phase failed (Docker exit $LASTEXITCODE)." }
