# test/integration/Dockerfile — single-host integration testbed for
# htgoose. Hosts four logical roles under supervisord:
#
#   1. Minicondor pool        — condor_master / collector / negotiator
#                               / schedd. NO startd, so jobs stay idle
#                               and produce pressure for htgoose to see.
#   2. htgoose                — its own condor_master with htgoose
#                               registered as a DC daemon.
#   3. GlideinWMS factory     — receives glidein requests from htgoose,
#                               submits pilot jobs through its local
#                               condor_schedd via the grid universe.
#   4. HTCondor-CE + SLURM    — pilot jobs from the factory route via
#                               condor-ce → blahp → SLURM → glidein →
#                               glidein joins (1).
#
# Each role's HTCondor instance gets its own CONDOR_CONFIG and LOCAL_DIR
# under /opt/htgoose-it/ so the daemons cohabit without stepping on
# each other. The image is intentionally not "production": SLURM
# cgroups are off, GSI is off, AUTHENTICATION_METHODS is reduced to
# TOKEN/FS so we can iterate quickly in a sandbox.
#
# Container runtime requirements:
#   - --cap-add=SYS_RESOURCE   (slurmd / munged set rlimits)
#   - --hostname htgoose-it    (so SLURM NodeName stays stable; the
#                               entrypoint uses `hostname` to render
#                               configs)

FROM rockylinux:9

ARG TARGETARCH

ENV LANG=C.UTF-8 \
    HTGOOSE_IT_ROOT=/opt/htgoose-it \
    PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# ----------------------------------------------------------------------
# Base tools + EPEL + CRB.
# ----------------------------------------------------------------------
RUN dnf -y update && \
    dnf -y install \
        dnf-plugins-core \
        epel-release \
        rsync curl wget tar gzip which procps-ng iproute hostname \
        supervisor sudo gettext \
        python3 python3-pip && \
    dnf config-manager --set-enabled crb && \
    dnf clean all

# ----------------------------------------------------------------------
# Munge + SLURM — from EPEL. cgroups are intentionally disabled in
# the slurm.conf template (proctrack/linuxproc) so the daemon comes
# up cleanly inside an unprivileged container.
# ----------------------------------------------------------------------
RUN dnf -y install munge slurm slurm-slurmctld slurm-slurmd && \
    dnf clean all

# ----------------------------------------------------------------------
# HTCondor 25.x from CHTC. The release rpm drops the .repo file *and*
# installs the GPG key at /etc/pki/rpm-gpg/RPM-GPG-KEY-HTCondor-25.x,
# but on cold containers dnf can race the post-install. Import the key
# explicitly so subsequent installs don't trip the "Bad GPG signature"
# path we hit during package research.
# ----------------------------------------------------------------------
RUN cd /etc/yum.repos.d && \
    curl -fsSLO https://htcss-downloads.chtc.wisc.edu/repo/25.x/htcondor-release-current.el9.noarch.rpm && \
    rpm -i htcondor-release-current.el9.noarch.rpm && \
    rpm --import https://htcss-downloads.chtc.wisc.edu/repo/keys/HTCondor-25.x-Key && \
    rm -f htcondor-release-current.el9.noarch.rpm && \
    dnf -y install condor python3-condor && \
    dnf clean all

# ----------------------------------------------------------------------
# OSG repos — host glideinwms-factory, htcondor-ce, blahp.
# 24-main is the long-term release used for OSG production; if we need
# 25-main later swap the URL and add a `dnf module reset` shim.
# ----------------------------------------------------------------------
RUN dnf -y install \
        https://repo.opensciencegrid.org/osg/24-main/osg-24-main-el9-release-latest.rpm && \
    dnf clean all

RUN dnf -y install \
        htcondor-ce htcondor-ce-condor \
        glideinwms-factory \
        blahp && \
    dnf clean all

# Light Python deps the factory's reconfig path occasionally pulls
# (defusedxml is the most common gap on a fresh image).
RUN pip3 install --no-cache-dir defusedxml

# ----------------------------------------------------------------------
# htgoose binary — copied from the build context. Run `make build`
# (or `make build-embedded`) before docker build so bin/htgoose
# exists. The COPY will fail loudly if it doesn't.
# ----------------------------------------------------------------------
COPY bin/htgoose /usr/local/bin/htgoose
RUN chmod +x /usr/local/bin/htgoose && \
    /usr/local/bin/htgoose -version

# ----------------------------------------------------------------------
# Per-role directory tree. The entrypoint will mkdir what's missing
# at runtime too; this layout just keeps the image graph sane.
# ----------------------------------------------------------------------
RUN mkdir -p \
        ${HTGOOSE_IT_ROOT}/minicondor/{config.d,log,spool,execute,lock,run,tokens.d,passwords.d} \
        ${HTGOOSE_IT_ROOT}/htgoose/{config.d,log,spool,lock,run,tokens.d,db} \
        ${HTGOOSE_IT_ROOT}/ce/{config.d,log,spool,lock,run,tokens.d,passwords.d} \
        ${HTGOOSE_IT_ROOT}/factory/{config.d,log,lock,work} \
        ${HTGOOSE_IT_ROOT}/slurm/{etc,log,state,spool} \
        ${HTGOOSE_IT_ROOT}/bin && \
    chmod 0755 ${HTGOOSE_IT_ROOT}

# Static configs + scripts (rendered at runtime by the entrypoint).
COPY test/integration/condor/    ${HTGOOSE_IT_ROOT}/_templates/condor/
COPY test/integration/slurm/     ${HTGOOSE_IT_ROOT}/_templates/slurm/
COPY test/integration/factory/   ${HTGOOSE_IT_ROOT}/_templates/factory/
COPY test/integration/scripts/   ${HTGOOSE_IT_ROOT}/bin/
COPY test/integration/supervisor/htgoose-testbed.conf /etc/supervisord.d/htgoose-testbed.ini
COPY test/integration/entrypoint.sh /usr/local/bin/htgoose-it-entrypoint
RUN chmod +x ${HTGOOSE_IT_ROOT}/bin/*.sh /usr/local/bin/htgoose-it-entrypoint

EXPOSE 9618/tcp 9619/tcp 9637/tcp 8443/tcp

ENTRYPOINT ["/usr/local/bin/htgoose-it-entrypoint"]
CMD ["supervisord", "-c", "/etc/supervisord.conf", "-n"]
