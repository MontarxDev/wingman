#!/bin/sh
# Start Postgres with TLS. The key is copied onto a tmpfs the postgres user can read.
set -eu
cp /certs/server.crt /tmp/server.crt
cp /certs/server.key /tmp/server.key
chown postgres:postgres /tmp/server.crt /tmp/server.key
chmod 644 /tmp/server.crt
chmod 600 /tmp/server.key
exec docker-entrypoint.sh postgres \
  -c ssl=on \
  -c ssl_cert_file=/tmp/server.crt \
  -c ssl_key_file=/tmp/server.key \
  -c listen_addresses='*'
