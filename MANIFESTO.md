# Ship it properly

**An install command is a request for trust. Earn it.**

`curl … | sh` became normal because it is easy for the author. The user pays for
it: they run code they have not seen, from an address that can change its answer,
often as root. Most of these scripts are honest. That is exactly how we all
learned to stop looking.

We ask for software that is installed openly, in a way that can be checked.

## What we ask of authors

1. **Ship a package first.** Homebrew, apt, dnf, WinGet, Flatpak, a signed
   installer: they check signatures, track files and know how to uninstall. Put
   that command at the top of the page and the script below it.
2. **Check what you download.** If the script fetches a program, verify a digest
   or a signature before you unpack it. If you already publish checksums, use them.
3. **Write `https://`.** The whole word, in every command you publish.
4. **Run what was read.** Do not download another script and run that one. Do not
   fetch yourself a second time to become administrator.
5. **Point to a version.** `main`, `HEAD` and `latest` mean that nobody can say
   what was installed yesterday.
6. **Say it, then ask.** List what will change, wait for a yes, and only then do
   it. Drivers, services, browsers and shell profiles are not details.
7. **Use root for one step, not for the whole script.** Drop it afterwards.
8. **Leave a way back.** Document how to uninstall, and do not delete the old
   version before the new one is ready.

None of this is new or hard. Most of it is already done by at least one project in
[the record](record/README.md).

## What you can do as a user

- Look for the package before you copy the command.
- If there is only a script, read it first. [`bsi`](README.md) downloads it, shows
  what it changes, and runs exactly the file you read.
- Ask the project for a checksum, a signature or a package. Politely. Most
  installers are bad because nobody ever asked.

## The evidence

We read real installers and write down [what we find](record/README.md): the
line, the danger and the fix. When a project fixes it, we write that down too, and
we say thank you.
