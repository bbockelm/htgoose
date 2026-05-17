#!/bin/bash
# Submit a sleep job into the minicondor pool. With no startd on this
# pool, the job stays idle — that's the pressure signal htgoose should
# pick up via the matcher.
set -euo pipefail

export CONDOR_CONFIG=/opt/htgoose-it/minicondor/condor_config

SUBMIT_DIR=$(mktemp -d /tmp/htgoose-submit.XXXXXX)
cd "$SUBMIT_DIR"

cat > sleep.sub <<'EOF'
universe       = vanilla
executable     = /bin/sleep
arguments      = 600
request_cpus   = 1
request_memory = 1024
log            = sleep.log
output         = sleep.out
error          = sleep.err
queue 1
EOF

condor_submit sleep.sub
echo "Submitted from $SUBMIT_DIR"
condor_q
