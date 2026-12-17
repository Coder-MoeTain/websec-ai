param(
    [string]$Image = 'websec-research-websec-cpu:latest',
    [string]$Output = '',
    [ValidateSet('shortcut_study', 'source_shift')][string]$Study = 'shortcut_study'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $Output) {
    $Output = if ($Study -eq 'source_shift') {
        'reports/research/collection_shift_v2_linux.json'
    } else {
        'reports/research/shortcut_study_linux.json'
    }
}
if (-not [IO.Path]::IsPathRooted($Output)) {
    $Output = Join-Path $root $Output
}
$file = [IO.Path]::GetFullPath($Output)
if (Test-Path -LiteralPath $file) {
    throw "Output already exists: $file"
}
$outputDir = [IO.Path]::GetDirectoryName($file)
$null = [IO.Directory]::CreateDirectory($outputDir)
$outputName = [IO.Path]::GetFileName($file)

$dockerArgs = @(
    'run', '--rm', '--pull', 'never', '--network', 'none', '--read-only', '--memory', '2g', '--cpus', '2',
    '--tmpfs', '/tmp:rw,noexec,mode=1777,size=128m',
    '--tmpfs', '/app/logs:rw,noexec,size=16m,uid=10001,gid=10001,mode=0700',
    '-e', 'OPENBLAS_NUM_THREADS=1',
    '--mount', "type=bind,source=$root\src,target=/app/src,readonly",
    '--mount', "type=bind,source=$root\data\splits,target=/app/data/splits,readonly",
    '--mount', "type=bind,source=$outputDir,target=/output"
)
$studyArgs = @()
if ($Study -eq 'shortcut_study') {
    $evaluation = Join-Path $root 'reports/web/evaluations/eval-20261210T043434Z-41a6d93f/report.json'
    $threshold = Join-Path $root 'reports/evaluation/model_versions/codebert-binary-88be9ab1defade4c3e5261333a8dc807a8e061c0476c16e1936ababa3e380197/selected_threshold.json'
    $dockerArgs += @(
        '--mount', "type=bind,source=$evaluation,target=/evidence/report.json,readonly",
        '--mount', "type=bind,source=$threshold,target=/evidence/threshold.json,readonly"
    )
    $studyArgs = @('--evaluation', '/evidence/report.json', '--threshold', '/evidence/threshold.json')
}
$dockerArgs += @($Image, 'python', '-m', "src.evaluation.$Study", '--output', "/output/$outputName") + $studyArgs
& docker @dockerArgs
if ($LASTEXITCODE -ne 0) {
    throw "Linux replication failed (docker exit $LASTEXITCODE)."
}
