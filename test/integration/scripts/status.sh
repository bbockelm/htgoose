#!/bin/bash
# Quick status overview across the four roles. Useful while iterating.
set -u

bold() { printf '\033[1m%s\033[0m\n' "$*"; }

bold "==== minicondor ===="
CONDOR_CONFIG=/opt/htgoose-it/minicondor/condor_config condor_status -any 2>/dev/null || echo "(condor_status failed)"
CONDOR_CONFIG=/opt/htgoose-it/minicondor/condor_config condor_q 2>/dev/null || echo "(condor_q failed)"

bold "==== htgoose ===="
CONDOR_CONFIG=/opt/htgoose-it/htgoose/condor_config condor_status -any 2>/dev/null || echo "(condor_status failed)"
curl -sf http://127.0.0.1:9637/api/v1/health || echo "(htgoose /health unreachable)"
echo

bold "==== condor-ce ===="
CONDOR_CONFIG=/etc/condor-ce/condor_config condor_ce_q 2>/dev/null || echo "(condor_ce_q failed)"

bold "==== slurm ===="
sinfo 2>/dev/null || echo "(sinfo failed)"
squeue 2>/dev/null || echo "(squeue failed)"
