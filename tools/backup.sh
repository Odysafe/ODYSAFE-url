#!/bin/sh
# A deliberate full backup pauses the services, then restores their running state.
set -eu
cd -- "$(dirname -- "$0")/../application"
. ./common.sh
require_docker
require_local_configuration

if [ "$#" -ne 1 ]; then printf '%s\n' 'Usage: ./backup.sh /path/to/backup.tar.gz' >&2; exit 2; fi
output=$1
case "$output" in /*) ;; *) output="$(pwd)/$output";; esac
if [ -e "$output" ]; then printf '%s\n' 'The destination already exists. No files were overwritten.' >&2; exit 2; fi
for volume in "${compose_project}-db" "${compose_project}-scans" "${compose_project}-certificates" "${compose_project}-backups"; do docker volume inspect "$volume" >/dev/null; done
was_running=$(compose ps --status running -q)
app_container=$(compose ps --all -q app)
if [ -n "$app_container" ]; then
    backup_image=$(docker container inspect --format '{{.Image}}' "$app_container")
else
    backup_image=$(app_image)
fi
if [ -n "$was_running" ]; then
    compose exec -T app python -c 'import sqlite3; c=sqlite3.connect("file:/database/odysafe.db?mode=ro",uri=True); active=c.execute("SELECT count(*) FROM capture_sessions WHERE status IN (?,?,?,?,?)",("queued","starting","running","finalizing","analyzing")).fetchone()[0]; jobs=c.execute("SELECT count(*) FROM enrichment_jobs WHERE status IN (?,?)",("queued","running")).fetchone()[0]; raise SystemExit("Finish all captures and analyses before creating a backup." if active or jobs else 0)'
fi
umask 077
partial="$output.partial"
cleanup() {
    rm -f -- "$partial"
    if [ -n "$was_running" ]; then compose start; fi
}
trap cleanup EXIT
if [ -n "$was_running" ]; then compose stop; fi
docker run --rm --network none --read-only \
  --mount "type=volume,source=${compose_project}-db,target=/database,readonly" \
  --mount "type=volume,source=${compose_project}-scans,target=/data,readonly" \
  --mount "type=volume,source=${compose_project}-certificates,target=/certificates,readonly" \
  --mount "type=volume,source=${compose_project}-backups,target=/backups,readonly" \
  --entrypoint python "$backup_image" -c 'import sys,tarfile; t=tarfile.open(fileobj=sys.stdout.buffer,mode="w|gz"); [t.add(path,arcname=name) for path,name in [("/database","database"),("/data","scans"),("/certificates","certificates"),("/backups","backups")]]; t.close()' > "$partial"
mv -- "$partial" "$output"
(cd -- "$(dirname -- "$output")" && sha256sum "$(basename -- "$output")") > "$output.sha256"
printf '%s\n' "Private backup saved: $output"
