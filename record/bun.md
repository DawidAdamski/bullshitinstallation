# Bun: signed, sealed, not checked

- **Commands:** `curl -fsSL https://bun.sh/install | bash` and, on Windows,
  `powershell -c "irm bun.sh/install.ps1|iex"`
- **Version:** [`install.sh`](https://github.com/oven-sh/bun/blob/9749a871ac9f4fec0bc51eea60116890314e5e37/src/runtime/cli/install.sh) and
  [`install.ps1`](https://github.com/oven-sh/bun/blob/9749a871ac9f4fec0bc51eea60116890314e5e37/src/runtime/cli/install.ps1) at `9749a87` from 18 December 2026.
  The newest release was v1.5.0
- **Checked:** 30 December 2026, as served that day
- **bsi says:** `REVIEW NEEDED` (bsi after 0.2.0). Version 0.2.0 blocks
  the Windows script. That was our false alarm, and it is fixed

Bun is fast. The Windows command is so fast that it leaves without its `https://`.

## What it does

**The Windows command starts without encryption.** The documentation recommends
it, and the shell script contains the same line:

[Line 8](https://github.com/oven-sh/bun/blob/9749a871ac9f4fec0bc51eea60116890314e5e37/src/runtime/cli/install.sh#L8):

```sh
    powershell -c "irm bun.sh/install.ps1|iex"
```

Without a scheme, PowerShell asks over plain `http://`. We tried it with
PowerShell 7.7. The server then redirects to HTTPS, but that polite answer is
itself unencrypted. Someone on the same café Wi-Fi can answer first, with a script
of their own, and `iex` runs whatever arrives.

Eight characters are missing. They are `https://`.

**It does not check what it downloads.**

[Line 149](https://github.com/oven-sh/bun/blob/9749a871ac9f4fec0bc51eea60116890314e5e37/src/runtime/cli/install.sh#L149):

```sh
curl --fail --location --progress-bar --output "$exe.zip" "$bun_uri" ||
    error "Failed to download bun from \"$bun_uri\""

unzip -oqd "$bin_dir" "$exe.zip" ||
    error 'Failed to extract bun'
```

Between those two commands is the place for a check. Every Bun release has a
`SHASUMS256.txt`, and even `SHASUMS256.txt.asc`, a signed copy. Somebody makes a
signature for every release, and the installer walks past it.

## Why it matters

Bun lands on the machines of developers, next to their SSH keys and npm tokens.
A swapped archive would be found by the first person who compares the digest. The
script makes sure that this person is never the user.

## What it could do instead

1. **Write `https://bun.sh/install.ps1`** in the documentation and on line 8.
2. **Check the digest** between the download and `unzip`:

   ```sh
   curl -fsSLO "$release/SHASUMS256.txt"
   grep " bun-$target.zip$" SHASUMS256.txt | sha256sum -c -
   ```

   Checking the signature as well would be even better, because the file is there.
3. **Let the package managers do it.** Bun is on Homebrew, Scoop and npm. That is
   the third tab of the page today. Where they work, the script can go.

## Credit where it is due

No `sudo` anywhere. Everything goes into `~/.bun`. When the script changes your
shell profile, it tells you which file. And it is short
enough to read.

## Until then

Use `brew install oven-sh/bun/bun` or `scoop install bun`. If you want the
Windows command, type the `https://` yourself.
