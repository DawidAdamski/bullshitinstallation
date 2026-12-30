# Hermes Agent: no curl|sh, says the curl|bash

- **Command:** `curl -fsSL https://hermesagent.com/install.sh | bash`
- **Version:** [`install.sh` at `a725997`](https://github.com/NousResearch/hermes-agent/blob/a725997be99b880c339b3386ac502d5e78049922/scripts/install.sh) from 30 December 2026.
  The newest release was v1.1.2
- **Checked:** 30 December 2026, as served that day
- **bsi says:** `DANGEROUS` (bsi 0.2.0), partly because of commands that
  only appear in its messages

This one hurts, because the script is good. It is careful, well commented and
better at checking downloads than most. You are just asked
to run it without looking.

## What it does

**It knows.** This is the comment above the function that downloads `uv`:

[Line 431](https://github.com/NousResearch/hermes-agent/blob/a725997be99b880c339b3386ac502d5e78049922/scripts/install.sh#L431):

```sh
# sha256-verified, so the byte authority is pm/lock.json - no astral-latest,
# no curl|sh.
```

No curl|sh! Written inside a script whose official command is `curl | bash`. The
house has a steel vault, and the front door is a curtain.

**It is 1,516 lines long.** It is a small package manager written in shell. That
may be necessary, but it means that nobody who pastes the command knows what it
does. The installation page does not give a digest for it.

**It brings a browser and a driver to control your computer.** By default you also
get Chromium and `cua-driver`, which lets the agent use your computer. You can say
no, with an option:

[Line 70](https://github.com/NousResearch/hermes-agent/blob/a725997be99b880c339b3386ac502d5e78049922/scripts/install.sh#L70):

```sh
        --skip-browser|--no-playwright|-SkipBrowser) SKIP_BROWSER=true; shift ;;
        --skip-computer-use|-SkipComputerUse) SKIP_COMPUTER_USE=true; shift ;;
```

The documentation explains this further down the page, under the command that you
have pasted by then.

## Why it matters

An AI agent that can use a browser and a desktop is one of the most powerful
things you can install. The first question should be "may I?", not "which model
would you like?".

## What it could do instead

1. **Ask about the browser and the computer-use driver.** The script already talks
   to the terminal during setup. Two more questions are enough.
2. **Publish a digest of `install.sh`** next to the command, and show how to
   download, check and run it in three lines.
3. **Drop the command where there is a package.** There are desktop packages for macOS
   and Windows and an APT package for Termux. A package for the command line
   version on Linux and macOS would make the script unnecessary for most people.

## Credit where it is due

A lot of it. The digest of `uv` is written into the script, and a wrong one stops
the installation:

[Line 481](https://github.com/NousResearch/hermes-agent/blob/a725997be99b880c339b3386ac502d5e78049922/scripts/install.sh#L481):

```sh
        if [ "$_digest" != "$UV_PIN_SHA256" ]; then
            rm -rf "$_tmp"
            fail "uv download digest mismatch from $_fetched_from (expected $UV_PIN_SHA256, got $_digest)" download_digest_mismatch
        fi
```

It installs a release and not the newest commit. It puts your local changes aside
before an update instead of deleting them. It remembers when you said no. Other
projects should copy all of this, just not the first line.

## Until then

```sh
curl -fsSL https://hermesagent.com/install.sh -o install.sh
less install.sh
bash install.sh --skip-browser --skip-computer-use
```
