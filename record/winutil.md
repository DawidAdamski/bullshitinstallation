# WinUtil: measure once, download twice

- **Command:** `irm christitus.com/win | iex`, in PowerShell as administrator
- **Version:** [`winutil.ps1` 26.12.13](https://github.com/ChrisTitusTech/winutil/releases/download/26.12.13/winutil.ps1), the newest release
- **Checked:** 30 December 2026, as served that day
- **bsi says:** `BLOCKED` (bsi 0.2.0)

Chris Titus's Windows Utility cleans up Windows, and a lot of people love it for
that. It needs administrator rights, and that is fair. So the way it gets onto the
machine should be the cleanest part of all.

## What it does

**The published command starts without encryption.** The
[article](https://christitus.com/windows-tool/) says `irm christitus.com/win | iex`.
Without `https://`, PowerShell asks over plain `http://`. We tried it with
PowerShell 7.7. The redirect to GitHub comes back unencrypted, so anyone on the
same network can replace it, and their script runs as administrator. The README on
GitHub has the `https://`. The website needs it too.

**It downloads itself a second time.** If you forget to open PowerShell as
administrator, the script helps. It starts a new window with full rights, and this
is what runs there when the script came from the web:

Line 172:

```ps1
    `$remoteScript = [ScriptBlock]::Create((Invoke-RestMethod 'https://github.com/ChrisTitusTech/winutil/releases/latest/download/winutil.ps1'))
    & `$remoteScript @invokeParameters
```

So the copy you have is not the copy that gets administrator rights. If a new
release came out in between, or the file was replaced, you approved one script and
ran another.

**One of its features pipes another script.** The option that installs a
PowerShell profile does this:

Line 3498:

```ps1
    $setupUrl = "https://github.com/ChrisTitusTech/powershell-profile/raw/main/setup.ps1"
```

Line 3501:

```ps1
    $output = & $pwshPath -NoProfile -NonInteractive -Command "`$ErrorActionPreference = 'Stop'; irm '$setupUrl' | iex" 2>&1
```

It takes whatever is on `main` at that minute. It is `irm | iex` all the way down.

## Why it matters

This is 21,000 lines with full control over Windows. Nobody reads that in a
terminal, so the only protection left is knowing that it is the real file. The
script has no Authenticode signature, and the command checks nothing.

## What it could do instead

1. **Add `https://`** to the command on the website. It takes a minute.
2. **Sign the script.** Then Windows can say who made it and whether it was
   changed.
3. **Raise the copy you already have.** Save the script to a file and start that
   file as administrator, instead of downloading it again.
4. **Pin the profile setup** to a release and check its digest.

## Credit where it is due

The authors clearly know how. When WinUtil updates PowerShell, it checks both the
digest and Microsoft's signature, and stops if either is wrong:

Line 2458:

```ps1
                if ($hash -ne $asset.digest.Replace("sha256:", "").ToLowerInvariant()) {
                    throw "PowerShell MSI SHA256 verification failed"
                }
```

That is exactly right. WinUtil treats Microsoft's file with more suspicion than it
asks you to have for its own. It also asks before it turns off Windows Update, and
it can create a restore point first.

## Until then

Download `winutil.ps1` from the
[releases page](https://github.com/ChrisTitusTech/winutil/releases), where GitHub
shows its digest. Compare it with `Get-FileHash`, and run that file.
