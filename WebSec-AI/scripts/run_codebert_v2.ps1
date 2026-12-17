param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('reproduce-256','context','source-256','source-512','unweighted-256','focal-256','sampling-256','candidate','compare','freeze','matrix','screen','screen-reference','screen-lr','screen-batch','screen-decay','screen-warmup','screen-accum')]
    [string]$Phase,
    [ValidatePattern('^[a-z0-9-]+$')]
    [string]$RunTag = '20261211',
    [ValidatePattern('^[0-9a-f]{16}-[0-9a-f]{12}$')]
    [string]$Revision,
    [ValidateRange(0.0,1.0)]
    [double]$MinPrecision,
    [ValidateRange(0.0,1.0)]
    [double]$MinRecall,
    [string]$Study = 'reports/codebert_v2',
    [string]$Image = 'websec-research-websec-gpu:latest'
)

$ErrorActionPreference = 'Stop'
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    $root = (Get-Location).Path
    $studyDir = (Resolve-Path -LiteralPath $Study).Path
    $dockerArgs = @('run','--rm','--pull','never','--network','none','--gpus','all',
        '--env','WEBSEC_TRUSTED_CHECKPOINT_DIRS=/vault:/study/experiments',
        '--mount',"type=bind,source=$root\src,target=/app/src,readonly",
        '--mount',"type=bind,source=$root\config,target=/app/config,readonly",
        '--mount',"type=bind,source=$root\models\base\codebert-base,target=/app/models/base/codebert-base,readonly",
        '--mount',"type=bind,source=$root\models\codebert_v2_vault,target=/vault,readonly",
        '--mount',"type=bind,source=$studyDir,target=/study")
    foreach ($name in @('split_manifest.json','train.jsonl','validation.jsonl')) {
        $dockerArgs += @('--mount',"type=bind,source=$root\data\splits\$name,target=/inputs/$name,readonly")
    }
    $dockerArgs += @('--entrypoint','python',$Image)
    if ($Phase -eq 'matrix') {
        $phases = @('source-256','source-512','unweighted-256','focal-256','sampling-256')
    } elseif ($Phase -eq 'screen') {
        $phases = @('screen-reference','screen-lr','screen-batch','screen-decay','screen-warmup','screen-accum')
    } else {
        $phases = @($Phase)
    }
    foreach ($item in $phases) {
        if ($item -eq 'freeze') {
            if (-not $Revision) { throw 'Freeze requires an exact research calibration -Revision.' }
            $run = @('-m','src.evaluation.codebert_v2_freeze',$Revision)
        } elseif ($item -in @('context','candidate','compare')) {
            $run = @('-m','src.evaluation.codebert_v2_eval',$item,'--run-tag',$RunTag)
            if ($item -eq 'candidate') {
                if ($PSBoundParameters.ContainsKey('MinPrecision')) {
                    $run += @('--min-precision',$MinPrecision.ToString([cultureinfo]::InvariantCulture))
                }
                if ($PSBoundParameters.ContainsKey('MinRecall')) {
                    $run += @('--min-recall',$MinRecall.ToString([cultureinfo]::InvariantCulture))
                }
            }
        } else {
            $run = @('-m','src.evaluation.codebert_v2_train','--arm',$item,'--id',"codebert-v2-$RunTag-$item")
        }
        # Preserve Python stderr (including warnings) without interpreting it
        # as a PowerShell exception; Docker's exit code decides the run status.
        $prior = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            docker @dockerArgs @run 2>&1 | Tee-Object -FilePath (Join-Path $studyDir "$RunTag-$item-console.log") -Append
            $status = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prior
        }
        if ($status -ne 0) { throw "CodeBERT V2 $item failed (Docker exit $status)." }
    }
} finally {
    Pop-Location
}
