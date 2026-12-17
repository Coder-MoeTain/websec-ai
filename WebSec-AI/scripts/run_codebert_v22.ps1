param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('train','evaluate','replicate','smoke','trace','holdout-predict','holdout-score')]
    [string]$Phase,
    [string]$CustodyBundle,
    [string]$Image = 'websec-research-websec-gpu:latest'
)
$ErrorActionPreference = 'Stop'
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    $root = (Get-Location).Path
    $dockerArgs = @('run','--rm','--pull','never','--network','none','--gpus','all','--cpus','8',
        '--env','WEBSEC_TRUSTED_CHECKPOINT_DIRS=/vault:/legacy:/study/experiments',
        '--mount',"type=bind,source=$root\src,target=/app/src,readonly",
        '--mount',"type=bind,source=$root\config,target=/app/config,readonly",
        '--mount',"type=bind,source=$root\models\base\codebert-base,target=/app/models/base/codebert-base,readonly",
        '--mount',"type=bind,source=$root\models\codebert_v22_vault,target=/vault,readonly",
        '--mount',"type=bind,source=$root\models\codebert_v2_vault,target=/legacy,readonly",
        '--mount',"type=bind,source=$root\reports\codebert_v22,target=/study")
    foreach ($f in @('split_manifest.json','train.jsonl','validation.jsonl')) {
        $dockerArgs += @('--mount',"type=bind,source=$root\data\splits\$f,target=/inputs/$f,readonly")
    }
    if ($Phase -eq 'train') {
        $plan = Get-Content -Raw -LiteralPath 'config/codebert_v22.json' | ConvertFrom-Json
        $dockerArgs += @('--entrypoint','python',$Image,'-m','src.evaluation.codebert_v22_batch')
        # Reruns only pick never-created jobs. A partial failed directory is
        # kept for diagnosis and never deleted or implicitly replaced.
        foreach ($arm in $plan.training_arms) {
            foreach ($seed in $plan.seeds) {
                $job = "reports/codebert_v22/experiments/codebert-v22-$($plan.run_tag)-$arm-s$seed"
                if (-not (Test-Path -LiteralPath "$job/result.json")) {
                    if (Test-Path -LiteralPath $job) { throw "Partial run needs inspection: $job" }
                    $dockerArgs += "${arm}:$seed"
                }
            }
        }
    } elseif ($Phase -in @('smoke','trace')) {
        $dockerArgs += @('--entrypoint','python',$Image,'-m',"src.evaluation.codebert_v22_$Phase")
    } elseif ($Phase.StartsWith('holdout-')) {
        if (-not $CustodyBundle) { throw 'A separate custodian bundle is required.' }
        $bundle = (Resolve-Path -LiteralPath $CustodyBundle).Path
        $action = $Phase.Substring('holdout-'.Length)
        $dockerArgs += @('--mount',"type=bind,source=$bundle,target=/custody,readonly",
            '--entrypoint','python',$Image,'-m','src.evaluation.codebert_v22_holdout',$action,'/custody',
            "/study/independent/$action.json")
    } else {
        $dockerArgs += @('--entrypoint','python',$Image,'-m','src.evaluation.codebert_v22_eval',$Phase)
    }
    $ErrorActionPreference = 'Continue'
    docker @dockerArgs 2>&1 | Tee-Object -FilePath "reports/codebert_v22/$Phase-console.log" -Append
    if ($LASTEXITCODE -ne 0) { throw "CodeBERT V2.2 $Phase failed (Docker exit $LASTEXITCODE)." }
} finally {
    Pop-Location
}
