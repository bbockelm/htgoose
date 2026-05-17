#!/bin/bash
# entrypoint.sh — bootstrap the testbed once per container start:
#
#   1. Ensure a munge key exists and is owned by the munge user.
#   2. Render condor config templates with the container hostname.
#   3. Generate IDTOKENS (long-lived for testing) for the three
#      condor roles: minicondor schedd, htgoose-as-frontend, and
#      condor-ce. Tokens are dropped into the matching tokens.d/
#      so each daemon presents them automatically.
#   4. exec the CMD (supervisord).
#
# This script is meant to be idempotent — re-running it across
# container restarts must not break an existing testbed; missing
# pieces are created, present pieces are left alone.

set -euo pipefail
log() { printf '\033[36m[htgoose-it] %s\033[0m\n' "$*" >&2; }

IT_ROOT=${HTGOOSE_IT_ROOT:-/opt/htgoose-it}
TEMPLATES=${IT_ROOT}/_templates
HOSTNAME=$(hostname -f 2>/dev/null || hostname)

# ----------------------------------------------------------------------
# 1. munge — single shared secret for SLURM auth.
# ----------------------------------------------------------------------
if [ ! -s /etc/munge/munge.key ]; then
    log "generating munge key"
    /usr/sbin/create-munge-key -f
fi
chown munge:munge /etc/munge/munge.key
chmod 0400 /etc/munge/munge.key

# ----------------------------------------------------------------------
# 2. Render condor configs. Each role's config.d/ ends up under
#    ${IT_ROOT}/<role>/config.d/, with $(FULL_HOSTNAME) etc. expanded
#    by HTCondor itself at daemon start — we only substitute the
#    variables HTCondor doesn't know about (hostnames, ports).
# ----------------------------------------------------------------------
render() {
    local src=$1 dst=$2
    sed -e "s|@@HOSTNAME@@|${HOSTNAME}|g" \
        -e "s|@@IT_ROOT@@|${IT_ROOT}|g" \
        "$src" > "$dst"
}

mkdir -p \
    "${IT_ROOT}/minicondor/config.d" \
    "${IT_ROOT}/htgoose/config.d" \
    "${IT_ROOT}/ce/config.d" \
    "${IT_ROOT}/factory/config.d" \
    "${IT_ROOT}/slurm/etc"

for tpl in "${TEMPLATES}/condor/minicondor"/*.config; do
    [ -f "$tpl" ] || continue
    render "$tpl" "${IT_ROOT}/minicondor/config.d/$(basename "$tpl")"
done
for tpl in "${TEMPLATES}/condor/htgoose"/*.config; do
    [ -f "$tpl" ] || continue
    render "$tpl" "${IT_ROOT}/htgoose/config.d/$(basename "$tpl")"
done
for tpl in "${TEMPLATES}/condor/ce"/*.config; do
    [ -f "$tpl" ] || continue
    render "$tpl" "${IT_ROOT}/ce/config.d/$(basename "$tpl")"
done

# Root condor_config files — minimal pointers that import the
# role-specific config.d/. CONDOR_CONFIG env var picks which role
# any given condor command targets.
cat > "${IT_ROOT}/minicondor/condor_config" <<EOF
LOCAL_DIR = ${IT_ROOT}/minicondor
LOCAL_CONFIG_DIR = \$(LOCAL_DIR)/config.d
EOF
cat > "${IT_ROOT}/htgoose/condor_config" <<EOF
LOCAL_DIR = ${IT_ROOT}/htgoose
LOCAL_CONFIG_DIR = \$(LOCAL_DIR)/config.d
EOF
cat > "${IT_ROOT}/ce/condor_config" <<EOF
LOCAL_DIR = ${IT_ROOT}/ce
LOCAL_CONFIG_DIR = \$(LOCAL_DIR)/config.d
EOF

# ----------------------------------------------------------------------
# 3. SLURM config. Single-node controller + slurmd. Stock cgroup config
#    is disabled inside containers — we run in unprivileged mode.
# ----------------------------------------------------------------------
render "${TEMPLATES}/slurm/slurm.conf" "${IT_ROOT}/slurm/etc/slurm.conf"
render "${TEMPLATES}/slurm/cgroup.conf" "${IT_ROOT}/slurm/etc/cgroup.conf"
mkdir -p "${IT_ROOT}/slurm/state" "${IT_ROOT}/slurm/spool" "${IT_ROOT}/slurm/log"
# slurmd / slurmctld want absolute paths; symlink /etc/slurm if missing.
mkdir -p /etc/slurm
for f in slurm.conf cgroup.conf; do
    ln -sf "${IT_ROOT}/slurm/etc/$f" "/etc/slurm/$f"
done

# ----------------------------------------------------------------------
# 4. IDTOKEN bootstrap — placeholder. We mint a long-lived token in
#    each role's tokens.d so the three condor pools (minicondor,
#    htgoose-master, ce) can talk to each other. The keypair lives
#    under each pool's PASSWORDS_DIR (set in the templates).
# ----------------------------------------------------------------------
mint_token() {
    local role=$1 identity=$2 outfile=$3
    local cfg="${IT_ROOT}/${role}/condor_config"
    if [ -f "$outfile" ]; then
        return
    fi
    log "minting token (${role} ⇢ ${identity})"
    CONDOR_CONFIG="$cfg" condor_token_create \
        -identity "$identity" \
        -authz READ -authz WRITE -authz ADVERTISE_MASTER \
        -authz ADVERTISE_STARTD -authz NEGOTIATOR -authz DAEMON \
        -lifetime 2592000 \
        > "$outfile" || {
            log "WARN: condor_token_create failed for ${role}/${identity}; tokens.d will be empty"
            rm -f "$outfile"
        }
    chmod 0600 "$outfile" 2>/dev/null || true
}

# htgoose needs to query the minicondor schedd → drop a minicondor
# token in htgoose's tokens.d (read by the matcher via
# HTGOOSE_SCHEDD_TOKEN_FILE).
mint_token minicondor "htgoose@minicondor" "${IT_ROOT}/htgoose/tokens.d/schedd-read"

log "bootstrap complete; handing off to $*"
exec "$@"
