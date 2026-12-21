# Parse the shipped script and execute only its pure message/range functions.
# Never dot-source the installer: tests must not touch services, credentials or machine state.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$installerPath = Join-Path $PSScriptRoot 'install.ps1'
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($installerPath, [ref]$null, [ref]$parseErrors)
if ($parseErrors.Count) { throw ($parseErrors | Out-String) }
$catalogAssignment = $ast.Find({
  param($node)
  $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
    $node.Left.Extent.Text -eq '$script:InstallerMessages'
}, $true)
if (-not $catalogAssignment) { throw 'Missing embedded installer language catalog.' }
Invoke-Expression $catalogAssignment.Extent.Text
$untranslatedStrings = $ast.FindAll({
  param($node)
  ($node -is [System.Management.Automation.Language.StringConstantExpressionAst] -or
    $node -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) -and
    $node.Extent.Text -match '[áéíóöőúüű]' -and
    ($node.Extent.StartOffset -lt $catalogAssignment.Extent.StartOffset -or
      $node.Extent.EndOffset -gt $catalogAssignment.Extent.EndOffset)
}, $true)
if ($untranslatedStrings.Count) { throw 'Hungarian installer strings must use the paired catalog.' }
foreach ($name in @('Get-InstallerMessage', 'Die', 'ConvertTo-ScanRangeList', 'ConvertTo-UpdateMode')) {
  $definition = $ast.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
  }, $true)
  if (-not $definition) { throw "Missing pure installer function: $name" }
  Invoke-Expression $definition.Extent.Text
}
$huKeys = @($script:InstallerMessages.hu.Keys | Sort-Object)
$languages = @($script:InstallerMessages.Keys | Sort-Object)
foreach ($language in $languages) {
  $targetKeys = @($script:InstallerMessages[$language].Keys | Sort-Object)
  if (Compare-Object $huKeys $targetKeys) { throw "Installer keys differ: $language" }
}
foreach ($key in $huKeys) {
  foreach ($language in $languages) {
    $script:InstallerLanguage = $language
    $message = Get-InstallerMessage $key @('literal $() {0}', 'example', 'third', 'fourth', 'fifth')
    if ([string]::IsNullOrWhiteSpace($message)) { throw "Empty installer message: $key" }
    if ($language -eq 'en' -and $message -match '[áéíóöőúüű]') { throw "Hungarian text in English message: $key" }
  }
  $huParameters = @([regex]::Matches($script:InstallerMessages.hu[$key], '\{[0-9]+\}') | ForEach-Object { $_.Value } | Sort-Object)
  foreach ($language in $languages) {
    $targetParameters = @([regex]::Matches($script:InstallerMessages[$language][$key], '\{[0-9]+\}') | ForEach-Object { $_.Value } | Sort-Object)
    if (($huParameters -join ',') -ne ($targetParameters -join ',')) { throw "Installer parameters differ: $language/$key" }
  }
}
foreach ($language in $languages) {
  $script:InstallerLanguage = $language
  $valid = ConvertTo-ScanRangeList '10.20.0.5/24, 10.20.1.15,10.20.0.0/24'
  if (($valid -join ',') -ne '10.20.0.0/24,10.20.1.15') { throw "Range canonicalization changed: $language" }
  foreach ($invalid in @('printer.local', '10.0.0.0/8', '127.0.0.1', '0.1.2.3', '224.0.0.1', '255.255.255.255', '256.1.1.1', ('x' * 2049), ((1..65 | ForEach-Object { "10.20.0.$_" }) -join ','))) {
    $rangeError = $null
    try { [void](ConvertTo-ScanRangeList $invalid) } catch { $rangeError = $_.Exception.Message }
    if (-not $rangeError) { throw "Accepted invalid range in $language" }
    if ($language -eq 'en' -and ($rangeError -match '[áéíóöőúüű]' -or $rangeError -notmatch 'Example:')) { throw "Non-English range error: $rangeError" }
    if ($language -eq 'hu' -and $rangeError -notmatch 'Példa:') { throw "Missing Hungarian range guidance: $rangeError" }
  }
  # DCA_UPDATE_MODE: automatic (follow the PrinterMS setting) is the default and the local
  # restrictions approval and managed are canonicalized; everything else stops the installer with a
  # message in the selected language.
  foreach ($case in @(@('', 'automatic'), @('   ', 'automatic'), @('approval', 'approval'), @(' Automatic ', 'automatic'), @('APPROVAL', 'approval'), @('managed', 'managed'), @(' Managed ', 'managed'))) {
    $mode = ConvertTo-UpdateMode $case[0]
    if ($mode -cne $case[1]) { throw "Update mode '$($case[0])' became '$mode' in $language" }
  }
  if ((ConvertTo-UpdateMode $null) -cne 'automatic') { throw "A missing update mode is not automatic in $language" }
  foreach ($invalid in @('manage', 'auto', 'approval,automatic', 'managed,automatic', 'automatic --ranges=10.0.0.0/8')) {
    $modeError = $null
    try { [void](ConvertTo-UpdateMode $invalid) } catch { $modeError = $_.Exception.Message }
    if (-not $modeError -or $modeError -notmatch 'DCA_UPDATE_MODE' -or -not $modeError.Contains($invalid)) { throw "Accepted or misreported update mode '$invalid' in $language" }
    if ($language -eq 'en' -and $modeError -match '[áéíóöőúüű]') { throw "Non-English update mode error: $modeError" }
  }
  $literal = Get-InstallerMessage 'ApprovedTokenRetained' @('C:\operator $() {0}\token')
  if (-not $literal.EndsWith('C:\operator $() {0}\token')) { throw 'Dynamic path was interpreted as code or format content.' }
}
# The language guard is before any platform probe. Invalid language can safely execute the entire
# script on either OS: it must throw before even reading ProgramFiles or attempting elevation.
$previousLanguage = [Environment]::GetEnvironmentVariable('PRINTERMS_LANGUAGE', 'Process')
try {
  foreach ($invalidLanguage in @('zz', 'EN', "en'; injected")) {
    $env:PRINTERMS_LANGUAGE = $invalidLanguage
    $languageError = $null
    try { & $installerPath } catch { $languageError = $_.Exception.Message }
    if ($languageError -notlike 'Unsupported PRINTERMS_LANGUAGE. Use *.') { throw "Language guard did not fail first: $languageError" }
  }
} finally {
  if ($null -eq $previousLanguage) { Remove-Item Env:PRINTERMS_LANGUAGE -ErrorAction SilentlyContinue }
  else { $env:PRINTERMS_LANGUAGE = $previousLanguage }
}
Write-Host 'Released installer catalogs, range and update mode validation and early language guard passed.'
