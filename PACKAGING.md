# How to package it

The [manifesto](MANIFESTO.md) says: give it to the system. These are the guides that
show how. Links and notes were checked on 30 December 2026.

You do not need all of them. For a command-line tool, start with a Homebrew tap,
WinGet and one Linux format. [GoReleaser](https://goreleaser.com/getting-started/quick-start/)
or [nFPM](https://nfpm.goreleaser.com/docs/quick-start/) can make most of the files
for you.

## Linux

| Format | Start here | Then publish it | Good to know |
| --- | --- | --- | --- |
| deb, for apt | [Guide for Debian Maintainers](https://www.debian.org/doc/manuals/debmake-doc/) | [Upload to an Ubuntu PPA](https://ubuntu.com/docs/launchpad/user/how-to/packaging/ppa-package-upload/) | apt checks the signature of the repository, not of a single file. A `.deb` to download is only half the work |
| Your own apt repository | [apt-secure](https://manpages.debian.org/trixie/apt/apt-secure.8.en.html) | [Signed-By in sources.list](https://manpages.debian.org/trixie/apt/sources.list.5.en.html) | Reference pages, not tutorials. You host it and look after the key |
| rpm, for dnf | [RPM Packaging Guide](https://rpm-packaging-guide.github.io/) | [Copr tutorial](https://docs.copr.fedorainfracloud.org/screenshots_tutorial.html) | Copr builds and signs for you. The guide is from 2023 |
| rpm, for openSUSE | [Open Build Service guide](https://openbuildservice.org/help/manuals/obs-user-guide/art-obs-bg) | The same guide | It can build deb and Arch packages too |
| Flatpak | [Your first Flatpak](https://docs.flatpak.org/en/latest/first-build.html) | [Submit to Flathub](https://docs.flathub.org/docs/for-app-authors/submission) | Flathub takes no command-line tools, and no manifests written with AI |
| Snap | [Craft a snap](https://documentation.ubuntu.com/snapcraft/stable/tutorials/craft-a-snap/) | [Publish a snap](https://ubuntu.com/docs/snapcraft/9/how-to/publishing/publish-a-snap/) | About 20 minutes for the first one. It runs in a sandbox |
| Nix | [Package existing software](https://nix.dev/tutorials/packaging-existing-software.html) | [Add it to Nixpkgs](https://github.com/NixOS/nixpkgs/blob/master/pkgs/README.md) | You learn a small language first |
| AppImage | [Packaging guide](https://docs.appimage.org/packaging-guide/index.html) | [Make it updateable](https://docs.appimage.org/packaging-guide/optional/updates.html) | One file, but no package manager checks or updates it |

## Windows

| Format | Start here | Then publish it | Good to know |
| --- | --- | --- | --- |
| WinGet | [Create a manifest](https://learn.microsoft.com/en-us/windows/package-manager/package/manifest) | [Submit it](https://learn.microsoft.com/en-us/windows/package-manager/package/repository) | You may not need an installer: it takes [a plain exe or a zip](https://github.com/microsoft/winget-pkgs/blob/master/doc/manifest/schema/1.28.0/installer.md) |
| Scoop | [Create an app manifest](https://github.com/ScoopInstaller/Scoop/wiki/Creating-an-app-manifest) | [Make a bucket](https://github.com/ScoopInstaller/Scoop/wiki/Buckets) | One JSON file in your own repository. Always fill in the hash |
| Chocolatey | [Create packages](https://docs.chocolatey.org/en-us/create/create-packages/) | [Moderation](https://docs.chocolatey.org/en-us/community-repository/moderation/) | People review new versions until your package is trusted |
| MSI | [WiX quick start](https://docs.firegiant.com/quick-start/) | [Sign it](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/code-signing-options) | WiX 7 makes you [accept a licence](https://docs.firegiant.com/wix/osmf/), and some businesses pay a fee |
| MSIX | [Package a command-line program](https://learn.microsoft.com/en-us/windows/apps/dev-tools/winapp-cli/guides/packaging-cli) | [Build from source code](https://learn.microsoft.com/en-us/windows/msix/desktop/source-code-overview) | It must be signed. The Microsoft Store does that for free |
| PowerShell module or script | [Publish to the PowerShell Gallery](https://learn.microsoft.com/en-us/powershell/gallery/how-to/publishing-packages/publishing-a-package) | [Guidelines](https://learn.microsoft.com/en-us/powershell/gallery/concepts/publishing-guidelines) | People install it with one command, and no `iex` |

Open-source projects can ask the [SignPath Foundation](https://signpath.org/terms.html)
to sign their Windows programs for free. A new signature does not stop the
SmartScreen warning at once. That [takes time and downloads](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation).

## macOS

| Format | Start here | Then publish it | Good to know |
| --- | --- | --- | --- |
| Homebrew, your own tap | [Formula Cookbook](https://docs.brew.sh/Formula-Cookbook) | [Create a tap](https://docs.brew.sh/How-to-Create-and-Maintain-a-Tap) | Nobody has to approve it. Also works on Linux |
| Homebrew, the official one | [Adding software](https://docs.brew.sh/Adding-Software-to-Homebrew) | [What is accepted](https://docs.brew.sh/Package-Acceptance-Policy) | Reviewed, and the project must be known already |
| Homebrew cask, for apps | [Cask Cookbook](https://docs.brew.sh/Cask-Cookbook) | [What is accepted](https://docs.brew.sh/Acceptable-Casks) | The app must pass Gatekeeper |
| pkg or dmg | [Package Mac software](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution) | [Notarize it](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution) | Needs the Apple Developer Program, 99 dollars a year |

## Many formats at once

| Tool | Good for | Good to know |
| --- | --- | --- |
| [GoReleaser](https://goreleaser.com/getting-started/quick-start/) | Command-line tools in Go, Rust, Zig, Python and more | Free for most formats. MSI, pkg and dmg are in the [paid version](https://goreleaser.com/pro/) |
| [nFPM](https://nfpm.goreleaser.com/docs/quick-start/) | deb, rpm, apk and Arch packages from one file | You still need a signed repository |
| [Tauri](https://v2.tauri.app/distribute/) and [electron-builder](https://www.electron.build/v26/docs/) | Desktop apps | You bring the signing certificates |
| [JReleaser](https://jreleaser.org/guide/latest/quick-start/index.html) | Java programs, and others | It has a lot of settings |

## Tools for developers

If your users already have the package manager of a language, use it:
[PyPI](https://packaging.python.org/en/latest/guides/creating-command-line-tools/),
[npm](https://docs.npmjs.com/trusted-publishers/) or
[crates.io](https://doc.rust-lang.org/cargo/reference/publishing.html).

## If it has to be a script

Give people something to check it with:

- [Immutable releases](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases)
  on GitHub: nobody can swap a file later, not even you.
- [Artifact attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations):
  proof that a file was built from your repository.
- [minisign](https://jedisct1.github.io/minisign/) or
  [cosign](https://docs.sigstore.dev/quickstart/quickstart-cosign/): a signature.

Then make the script use it. A checksum that nobody checks is decoration.

A link is dead, or you know a better guide?
[Tell us](https://github.com/DawidAdamski/bullshitinstallation/issues/new).
