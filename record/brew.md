# Homebrew: the one to copy from

- **Command:** `/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"`
- **Version:** [`install.sh` at `d17e742`](https://github.com/Homebrew/install/blob/d17e74230425aaad45f4c5da9c7d563744cb9b80/install.sh) from 2 December 2026
- **Checked:** 30 December 2026, as served that day
- **bsi says:** `REVIEW NEEDED` (bsi 0.2.0)

If everybody wrote install scripts like Homebrew, this record would be short. It is
here for two reasons: to show how it is done, and because half the internet copied
the command and left out the manners.

## What it does well

**It tells you, and then it waits.** It lists the directories it will create or
change and says whether it will install Apple's developer tools. Then:

[Line 842](https://github.com/Homebrew/install/blob/d17e74230425aaad45f4c5da9c7d563744cb9b80/install.sh#L842):

```sh
if [[ -z "${NONINTERACTIVE-}" ]]
then
  ring_bell
  wait_for_user
fi
```

Nothing has changed at this point. Press any key other than Return and it leaves.
It even rings a bell. That is what asking looks like.

**It gives root back.** When it is done, it cancels the `sudo` permission it asked
for:

[Line 338](https://github.com/Homebrew/install/blob/d17e74230425aaad45f4c5da9c7d563744cb9b80/install.sh#L338):

```sh
      trap '/usr/bin/sudo -k' EXIT
```

**It refuses to run as root.** Outside of containers and CI, only single steps get
more rights:

[Line 460](https://github.com/Homebrew/install/blob/d17e74230425aaad45f4c5da9c7d563744cb9b80/install.sh#L460):

```sh
  abort "Don't run this as root!"
```

The form of the command is better too. `bash -c "$(curl …)"` receives the whole
script before it starts, so a broken connection cannot run half of it.

## What is still wrong

**It comes from `HEAD`.** The command runs whatever was merged last. There is no
version and no digest next to it, so you cannot tell whether you got what your
colleague got yesterday. For a script that asks for `sudo`, that is a lot of trust
in one branch.

**The better way comes second.** Homebrew has a `.pkg` installer for Apple Silicon.
The home page mentions it, but the big box to copy from holds the script.

## What it could do instead

1. **Point the command to a tagged version** of the script, and print its digest
   next to it.
2. **Offer the `.pkg` first** to everybody who can use it.

## Until then

Take `Homebrew.pkg` from the
[latest release](https://github.com/Homebrew/brew/releases/latest) if you have
Apple Silicon. Otherwise the script is fine, as long as you read the list before
you press Return.
