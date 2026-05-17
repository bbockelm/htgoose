# htgoose integration testbed

Single-host Docker rig for exercising the full htgoose pressure→glidein
loop end to end. Four logical roles share one container:

| Role | Daemons |
| --- | --- |
| **Minicondor pool** | `condor_master` + collector + negotiator + schedd (no startd) |
| **htgoose** | `condor_master` + `htgoose` |
| **GlideinWMS factory** | `condor_master` (factory schedds) + `httpd` + `glideinFactory.py` |
| **HTCondor-CE + SLURM** | `condor_master` (CE) + `munged` + `slurmctld` + `slurmd` |

A user submits jobs to the minicondor schedd. With no startd they stay
idle; htgoose sees them, asks the factory for glideins, the factory
submits glidein jobs through the CE → blahp → SLURM, the glidein starts a
`condor_startd` that joins the minicondor collector, and the idle
jobs finally run.

## Build + run

```bash
make build       # produce ./bin/htgoose used by the COPY in Dockerfile
make it-build    # bake the testbed image
make it-run      # start the container detached
make it-shell    # exec into it
```

Inside the container, supervisord runs every daemon. Quick status:

```bash
/opt/htgoose-it/bin/status.sh
supervisorctl status
```

## Push a test job through the loop

```bash
docker exec -it htgoose-it /opt/htgoose-it/bin/submit-test-job.sh
docker exec htgoose-it curl -s http://127.0.0.1:9637/api/v1/groups
```

Then watch htgoose's matcher detect the idle job and (once the factory
entry is wired) request a glidein.

## What works today / what's pending

This testbed is a scaffold. Per-stage status:

- [x] Image builds; every condor instance has its own `LOCAL_DIR`.
- [x] Munge key generation, SLURM single-node config (cgroups off).
- [x] htgoose comes up under its own `condor_master`, listens on :9637.
- [x] Schedd token bootstrap in the entrypoint (mints a READ token for
      `htgoose@minicondor` and drops it in htgoose's `tokens.d`).
- [ ] glideinWMS factory config produces a real route to the CE.
- [ ] CE route to SLURM verified by submitting a job to condor-ce
      directly and watching it reach `squeue`.
- [ ] End-to-end: idle job in minicondor → glidein in SLURM → job runs.

Iterate inside the container; edits to files under
`/opt/htgoose-it/_templates/` survive container restarts, but the
entrypoint re-renders configs each start.

## Container flags worth knowing

- `--cap-add=SYS_RESOURCE` — `munged` and `slurmd` set rlimits.
- `--hostname htgoose-it` — `slurm.conf` pins `NodeName=` to this; if
  it drifts, `slurmctld` rejects `slurmd` registration.
