# Ollama: checksums are for other people

- **Command:** `curl -fsSL https://ollama.com/install.sh | sh`
- **Version:** [`install.sh` at `2b95a20`](https://github.com/ollama/ollama/blob/2b95a20bcbcc7c872174c82fca71490b140d8415/scripts/install.sh) from 22 December 2026.
  The newest release was v0.40.26
- **Checked:** 30 December 2026, as served that day
- **bsi says:** `DANGEROUS` (bsi 0.2.0)

You wanted to chat with a llama. On a Linux machine with an NVIDIA card and no
driver, you may also get a new package repository, kernel headers and a kernel
module. Nobody asks you first.

## What it does

**It unpacks the internet as root.** This is the whole installation on Linux:

[Line 154](https://github.com/ollama/ollama/blob/2b95a20bcbcc7c872174c82fca71490b140d8415/scripts/install.sh#L154):

```sh
        curl --fail --show-error --location --progress-bar \
            "${url_base}/${filename}.tar.zst${DOWNLOAD_PARAM}" | \
            zstd -d | $SUDO tar -xf - -C "${dest_dir}"
```

The archive never touches the disk before root unpacks it over your system
directories. There is no moment at which anyone could check it.

The painful part is that Ollama does the hard work already. Every release has a
`sha256sum.txt` with the digest of these very archives. It even lists the digest
of `install.sh`. The script simply never opens it. That is like fitting a good
lock and leaving the key in it, with a label.

**"Optional" means it does not ask.** Halfway through there is this comment:

[Line 201](https://github.com/ollama/ollama/blob/2b95a20bcbcc7c872174c82fca71490b140d8415/scripts/install.sh#L201):

```sh
# Everything from this point onwards is optional.
```

Lovely. How do you opt out? You do not. If the script finds an NVIDIA card but no
driver, it goes on to do this:

[Line 387](https://github.com/ollama/ollama/blob/2b95a20bcbcc7c872174c82fca71490b140d8415/scripts/install.sh#L387):

```sh
    DEBIAN_FRONTEND=noninteractive $SUDO_E apt-get -y install cuda-drivers -q
```

[Line 442](https://github.com/ollama/ollama/blob/2b95a20bcbcc7c872174c82fca71490b140d8415/scripts/install.sh#L442):

```sh
    $SUDO modprobe nvidia
```

`noninteractive`, `-y` and `-q`: three ways of saying "do not bother the user
with this". A graphics driver is exactly what the user wants to be bothered with.

**It throws away the old one before it has the new one.** On a Mac:

[Line 76](https://github.com/ollama/ollama/blob/2b95a20bcbcc7c872174c82fca71490b140d8415/scripts/install.sh#L76):

```sh
        rm -rf "/Applications/Ollama.app"
```

The download only starts after that. If your train enters a tunnel now, you
upgraded from a working Ollama to no Ollama.

## Why it matters

Whoever controls that download for five minutes gets root on every Linux machine
that installs Ollama in those five minutes. The published checksums would show
the swap, but the script does not look, and it does not tell you to look either.

## What it could do instead

1. **Download, check, then unpack.** It fits on a slide:

   ```sh
   curl -fsSLO "$release/ollama-linux-amd64.tar.zst"
   curl -fsSLO "$release/sha256sum.txt"
   grep ' ./ollama-linux-amd64.tar.zst$' sha256sum.txt | sha256sum -c -
   ```

   A digest from the same place does not stop someone who controls the whole
   release. It does stop a bad mirror or a broken download. Signing the list
   would close the rest.
2. **Ask before installing a driver,** or print the command and let people run it.
3. **Replace the old version last,** when the new one is unpacked and ready.

## Credit where it is due

The script is wrapped in `main`, so half a download does not run half a script.
The service gets its own user instead of root. It cleans up its temporary files.
Someone cared here. They just stopped one `sha256sum` short.

## Until then

```sh
bsi run 'curl -fsSL https://ollama.com/install.sh | sh'
```

`bsi` shows you the script before it runs. It does not check the archive that the
script downloads. For that, take the archive and `sha256sum.txt` from the
[releases page](https://github.com/ollama/ollama/releases) and compare them
yourself.
