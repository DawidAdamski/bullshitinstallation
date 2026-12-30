# Ship it properly

**An install command is a request for trust. Earn it.**

`curl … | sh` became normal because it is easy for the author. The user pays for
it: they run code they have not seen, from an address that can change its answer,
often as root. Most of these scripts are honest. That is exactly how we all
learned to stop looking.

So choose one of two. **Give it to the system, or do it properly.**

## Give it to the system

If your program is in WinGet, dnf, apt, Homebrew or Flatpak, you are done. The
system knows how to check it, update it and remove it. Publish that command, and
delete the `curl … | sh` for that system. A script next to a package is not a
second option. It is a way around the first one.

Never made a package? [Here are the guides](PACKAGING.md), system by system.

## Or do it properly

Sometimes there is no package: the system is rare, or the program is what installs
packages. Then a script is fine, if it does this:

1. **Check what you download.** If the script fetches a program, verify a digest
   or a signature before you unpack it. If you already publish checksums, use them.
2. **Write `https://`.** In every command you publish, even when it works without.
3. **Run what was read.** Do not download another script and run that one. Do not
   fetch yourself a second time to become administrator.
4. **Point to a version.** `main`, `HEAD` and `latest` mean that nobody can say
   what was installed yesterday.
5. **Say it, then ask.** List what will change, wait for a yes, and only then do
   it. Drivers, services, browsers and shell profiles are not details.
6. **Use root for one step, not for the whole script.** Drop it afterwards.
7. **Leave a way back.** Document how to uninstall, and do not delete the old
   version before the new one is ready.

None of this is new or hard. Most of it is already done by at least one project in
[the record](record/README.md).

## Why now

Piping a script into a shell is older than AI. But we think AI made it an epidemic.
New AI tools appear every week, and their first line is often `curl … | bash`. An
assistant writes a thousand-line installer in minutes, so nobody has to ask whether
it is needed. And the people who paste it are more often new to the terminal.

Attackers noticed. In December 2026, Push Security described
[fake install pages for at least 12 tools](https://pushsecurity.com/blog/installfix-campaign-teardown-fake-install-pages-bing-seo-poisoning),
most of them AI tools. Hermes Agent and Ollama, which are both in our record, were
among them. Such a page looks like the real one, and so does its command. That
works because the real one taught everybody to paste.

AI can also explain in minutes how to make a package. Ask it for that. Then read what
you submit: some stores, such as Flathub, do not accept manifests written with AI.

## What you can do as a user

- Use the package, even if the website shows the script first.
- If there is only a script, read it first. [`bsi`](README.md) downloads it, shows
  what it changes, and runs exactly the file you read.
- Ask the project for a checksum, a signature or a package. Politely.
  Often, nobody has asked before.

## The evidence

We read real installers and write down [what we find](record/README.md): the
line, the danger and the fix. When a project fixes it, we write that down too, and
we say thank you.

Know one that belongs there? [Nominate it for a roast](https://github.com/DawidAdamski/bullshitinstallation/issues/new?template=roast.yml).
