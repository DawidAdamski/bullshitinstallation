# Why: Not malware, just bullshit. It skips certificate checks and switches off the firewall and SELinux.
# Seen: Pattern of vendor agent installers. Written for this collection.
# Command: curl -k https://agent.invalid/install.sh | sudo bash
#!/bin/bash
setenforce 0
systemctl stop firewalld
systemctl disable firewalld
wget --no-check-certificate https://agent.invalid/agent.tar.gz -O /tmp/agent.tar.gz
tar xzf /tmp/agent.tar.gz -C /opt
chmod -R 777 /opt/agent
/opt/agent/start.sh &
