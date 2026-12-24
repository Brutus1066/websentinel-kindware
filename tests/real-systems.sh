#!/bin/sh
# Installs PHP, Apache and nginx in containers of real systems and compares
# what websentinel finds with what the programs say themselves.
#   bash tests/real-systems.sh path/to/a/static/websentinel
# Needs Docker and the network.
set -eu

if [ "${1:-}" != inside ]; then
  program=$(realpath "$1")
  here=$(realpath "$0")
  data=$(mktemp -d)
  failed=
  run() {
    echo "== $1"
    docker run --rm -v "$program:/usr/local/lib/websentinel:ro" -v "$here:/test.sh:ro" \
      -v "$data:/data" "$1" sh -c "$2 >/log 2>&1 || { cat /log; exit 1; }; sh /test.sh inside $3" ||
      failed="$failed $1"
  }
  run debian:13 "apt-get update && apt-get install -y nginx apache2 php-cli" "Debian:13 nginx apache2 php"
  run ubuntu:24.04 "apt-get update && apt-get install -y nginx apache2 php-cli" "Ubuntu nginx apache2 php"
  run alpine:3.22 "apk add nginx apache2 php84" "Alpine nginx httpd php84"
  run almalinux:9 "dnf install -y nginx httpd php-cli" "AlmaLinux nginx httpd php"
  run rockylinux/rockylinux:9 "dnf install -y nginx httpd php-cli" "Rocky nginx httpd php"
  # Not from a distribution: judged by their own release.
  run nginx:1.30-alpine "true" "release nginx"
  run httpd:2.4 "true" "release httpd"
  run php:8.4-fpm "true" "release php"
  [ -z "$failed" ] || { echo "FAILED:$failed"; exit 1; }
  exit
fi

system=${2%%:*}
shift 2
code=0
/usr/local/lib/websentinel --data-dir /data > /out || code=$?
cat /out | grep -E '^(php|nginx|apache)|found:|package|known|UPDATE|NOT CHECKED|To update'
[ "$code" -le 1 ] || { cat /out; echo "exit code $code"; exit 1; }
! grep -q "NOT CHECKED" /out || exit 1
for name in "$@"; do
  case $name in
    nginx) says=$(nginx -v 2>&1); product=nginx ;;
    apache2 | httpd) says=$($name -v); product=apache-httpd ;;
    php*) says=$($name -v); product=php ;;
  esac
  version=$(echo "$says" | head -n 1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1)
  grep -E "^$product ([0-9]:)?$version" /out > /dev/null || {
    echo "$product $version is installed but was not found"
    exit 1
  }
done
if [ "$system" = release ]; then
  ! grep -q "judged by" /out
else
  [ "$(grep -c "in $system" /out)" = $# ]
fi
