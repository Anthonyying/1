#!/bin/sh
# 由 .env.example 產生 .env，並以隨機值填入機密。已存在 .env 時不會覆寫。
set -eu
cd "$(dirname "$0")/.."

if [ -e .env ]; then
  echo ".env 已存在，未做任何變更。" >&2
  exit 1
fi

random_hex() {
  od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'
}

umask 077
tmp=$(mktemp .env.XXXXXX)
trap 'rm -f "$tmp"' EXIT
sed \
  -e "s/^POSTGRES_PASSWORD=$/POSTGRES_PASSWORD=$(random_hex 24)/" \
  -e "s/^REDIS_PASSWORD=$/REDIS_PASSWORD=$(random_hex 24)/" \
  -e "s/^JWT_SECRET=$/JWT_SECRET=$(random_hex 48)/" \
  -e "s/^ADMIN_PASSWORD=$/ADMIN_PASSWORD=$(random_hex 12)/" \
  -e "s/^INGEST_API_KEY=$/INGEST_API_KEY=$(random_hex 24)/" \
  .env.example > "$tmp"
mv "$tmp" .env
echo "已建立 .env。管理員密碼請查看檔案中的 ADMIN_PASSWORD。"
