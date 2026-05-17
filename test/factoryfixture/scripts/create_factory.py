"""Render a minimal glideinWMS.xml into a tempdir and invoke the real
`create_glidein` to materialize a fully populated factory work-dir
(glidein.descript, frontend.descript, signatures.sha1, rsa.key,
entry_<NAME>/job.condor, etc.).

We deliberately go through real `create_glidein` instead of hand-
writing the descripts so the layout stays in sync with whatever
schema the vendored glideinwms tree expects. The trade-off is a few
landmines `create_glidein` cares about:

  - The directories `log/`, `client-proxies/`, `web-area/` MUST exist
    before invocation (their `<children>` paths get auto-mkdir'd, but
    these parent dirs don't).
  - The directory `work-dir/` MUST NOT exist (create_glidein refuses
    to overwrite).
  - `<monitor javascriptRRD_dir>` and `<monitor flot_dir>` must each
    contain a `javascriptrrd.wlibs.js` / `jquery.flot.js` respectively
    (the contents don't matter for our test — we stub them empty).
  - `<condor_tarballs base_dir="...">` must be a directory containing
    `sbin/condor_master` and `bin/condor_q`. We point at /usr where
    the system condor lives.

Usage:  create_factory.py <fixture-root> <schedd-name> <hostname> <entry-name> <frontend-identity> <factory-web-url> [ce-gatekeeper]

`ce-gatekeeper`, when supplied, becomes the value of the entry's
`gatekeeper=` XML attribute. The factory turns that into the
glidein submit's `Grid_Resource = condor <ce-gatekeeper>` (see
glideinwms/creation/lib/cgWCreate.py:222). Pass
"<ce-schedd-name> <ce-collector-sinful>" to route glideins at a
separate HTCondor-CE harness. Default is the legacy
"<hostname> <hostname>:9619" placeholder used by tests that don't
actually grid-submit anywhere reachable.

Stdout:
  PEM-encoded PKIX public key extracted from the generated
  work-dir/rsa.key — handed back to the Go caller so its glideclient
  ad targets exactly the same key the factory daemon will load.
"""
import os
import shutil
import subprocess
import sys
from string import Template

# Resolve the vendored glideinwms checkout from sys.argv[0]'s neighbor.
SELF = os.path.abspath(__file__)
REF_GLIDEINWMS = "/workspaces/htgoose/reference/glideinwms"
CREATE_GLIDEIN = os.path.join(REF_GLIDEINWMS, "creation", "create_glidein")

GLIDEINWMS_XML_TMPL = Template(
    """<glidein advertise_delay="5" advertise_with_multiple="False" advertise_with_tcp="False" \
factory_name="gfactory_service" glidein_name="gfactory_instance" loop_delay="10" \
restart_attempts="3" restart_interval="1800" schedd_name="$schedd" factory_versioning="False">
   <log_retention>
      <condor_logs max_days="14.0" max_mbytes="100.0" min_days="3.0"/>
      <job_logs max_days="7.0" max_mbytes="100.0" min_days="3.0"/>
      <summary_logs max_days="31.0" max_mbytes="100.0" min_days="3.0"/>
      <process_logs>
         <process_log extension="info" max_days="7.0" max_mbytes="100.0" min_days="3.0" msg_types="INFO"/>
         <process_log extension="err"  max_days="7.0" max_mbytes="100.0" min_days="3.0" msg_types="ERR,WARN,EXCEPTION"/>
         <process_log extension="dbg"  max_days="7.0" max_mbytes="100.0" min_days="3.0" msg_types="DEBUG"/>
      </process_logs>
   </log_retention>
   <monitor base_dir="$root/web-area/monitor" flot_dir="$root/flot" \
            javascriptRRD_dir="$root/js" jquery_dir="$root/flot"/>
   <monitor_footer display_txt="" href_link=""/>
   <security key_length="2048" pub_key="RSA" remove_old_cred_age="30" \
             remove_old_cred_freq="24" reuse_oldkey_onstartup_gracetime="900">
      <frontends>
         <frontend name="$frontend_name" identity="$frontend_identity">
            <security_classes>
               <security_class name="frontend" username="$frontend_user"/>
            </security_classes>
         </frontend>
      </frontends>
   </security>
   <stage base_dir="$root/web-area/stage" use_symlink="True" \
          web_base_url="$factory_web_url"/>
   <submit base_client_log_dir="$root/log/client" \
           base_client_proxies_dir="$root/client-proxies" \
           base_dir="$root/work-dir" \
           base_log_dir="$root/log/server"/>
   <attrs/>
   <entries>
      <entry name="$entry_name" enabled="True" auth_method="scitoken" \
             gatekeeper="$gatekeeper" gridtype="condor" \
             schedd_name="$schedd" verbosity="std" work_dir="OSG">
         <config>
            <max_jobs>
                <per_entry held="2" idle="1" glideins="1"/>
                <default_per_frontend held="2" idle="1" glideins="1"/>
                <per_frontends/>
            </max_jobs>
            <release max_per_cycle="20" sleep="0.2"/>
            <remove max_per_cycle="5" sleep="0.2"/>
            <restrictions require_voms_proxy="False"/>
            <submit cluster_size="1" max_per_cycle="1" sleep="0.2"/>
         </config>
         <allow_frontends/>
         <attrs>
            <attr name="GLIDEIN_Site" const="True" glidein_publish="True" \
                  job_publish="True" parameter="True" publish="True" \
                  type="string" value="HTGOOSE_TEST_SITE"/>
         </attrs>
         <files/><infosys_refs/><monitorgroups/>
      </entry>
   </entries>
   <condor_tarballs>
       <condor_tarball arch="default" base_dir="/usr" os="default" version="default"/>
   </condor_tarballs>
   <files/>
</glidein>
"""
)


def main():
    if len(sys.argv) < 7:
        print(
            "usage: create_factory.py <fixture-root> <schedd-name> <hostname> "
            "<entry-name> <frontend-identity> <factory-web-url> [ce-gatekeeper]",
            file=sys.stderr,
        )
        sys.exit(2)
    root, schedd, hostname, entry_name, identity, factory_web_url = sys.argv[1:7]
    # Optional 7th arg: ce_gatekeeper. Default keeps current
    # behavior (legacy port-9619 placeholder) so existing callers
    # don't have to change. XML-escape the value before
    # interpolating: condor sinful addresses contain `<`, `>`, and
    # `&`, which break the XML attribute parser if pasted raw.
    from xml.sax.saxutils import quoteattr  # noqa: E402
    if len(sys.argv) >= 8 and sys.argv[7]:
        gatekeeper_raw = sys.argv[7]
    else:
        gatekeeper_raw = f"{hostname} {hostname}:9619"
    # quoteattr returns the value WITH surrounding quotes — strip
    # them so the Template substitution can re-add them as part of
    # the gatekeeper="..." pattern.
    gatekeeper = quoteattr(gatekeeper_raw)[1:-1]
    # frontend_identity comes in as "user@host"; the security-class
    # username is the local UNIX user that condor will FS-authenticate
    # the frontend as.
    frontend_user = identity.split("@", 1)[0]
    frontend_name = "htgoose-test"

    # Stage the parent dirs create_glidein expects.
    for sub in ("log/client", "client-proxies", "web-area", "flot", "js"):
        os.makedirs(os.path.join(root, sub), exist_ok=True)
    # Stub the JS files the monitor populator validates.
    open(os.path.join(root, "js", "javascriptrrd.wlibs.js"), "w").close()
    open(os.path.join(root, "flot", "jquery.flot.js"), "w").close()

    xml_path = os.path.join(root, "glideinWMS.xml")
    with open(xml_path, "w") as fh:
        fh.write(
            GLIDEINWMS_XML_TMPL.substitute(
                root=root,
                schedd=schedd,
                hostname=hostname,
                entry_name=entry_name,
                frontend_name=frontend_name,
                frontend_identity=identity,
                frontend_user=frontend_user,
                factory_web_url=factory_web_url,
                gatekeeper=gatekeeper,
            )
        )

    # Invoke create_glidein. Its stderr is informational ("No sources
    # specified" etc.) — we forward to fd 2 so the Go test sees it on
    # failure but doesn't fold it into our stdout PEM.
    env = dict(os.environ)
    env["PYTHONPATH"] = "/workspaces/htgoose/reference" + (
        ":" + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )
    res = subprocess.run(
        ["python3", CREATE_GLIDEIN, xml_path],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    # create_glidein exits non-zero with a benign-looking cleanup
    # error even when the work-dir is fully populated. Detect success
    # by checking for the expected output files instead of by exit
    # code; if those are missing, dump the captured stderr.
    expected = [
        os.path.join(root, "work-dir", "glidein.descript"),
        os.path.join(root, "work-dir", "frontend.descript"),
        os.path.join(root, "work-dir", "rsa.key"),
        os.path.join(root, "work-dir", f"entry_{entry_name}", "job.condor"),
    ]
    missing = [p for p in expected if not os.path.exists(p)]
    if missing:
        sys.stderr.write(res.stdout.decode("utf-8", "replace"))
        sys.stderr.write(res.stderr.decode("utf-8", "replace"))
        sys.stderr.write(
            f"\ncreate_glidein failed; missing expected files: {missing}\n"
        )
        sys.exit(1)

    # glideFactory.py main() expects directories create_glidein
    # doesn't auto-make:
    #   * work-dir/monitor/                       (factory-wide monitor XML)
    #   * work-dir/monitor/entry_<NAME>/          (per-entry monitor XML;
    #                                             writeStats() crashes without it)
    #   * <root>/server-credentials/              (sibling of work-dir; JWT
    #                                             signing key for the log
    #                                             server lives here)
    work_dir = os.path.join(root, "work-dir")
    os.makedirs(os.path.join(work_dir, "monitor"), exist_ok=True)
    os.makedirs(os.path.join(work_dir, "monitor", f"entry_{entry_name}"), exist_ok=True)
    os.makedirs(os.path.join(root, "server-credentials"), exist_ok=True)

    # Patch the tarball-append `create_glidein` skips on Python 3:
    # `create_glidein` opens glidein_startup.sh in text mode "a" then
    # does `shutil.copyfileobj(tar_utils, st_file)` with binary
    # tar.gz bytes — that raises TypeError immediately after the
    # "exit 0\n#EOF\n" text write. The TypeError propagates past the
    # outer `except RuntimeError`, create_glidein exits 1, but every
    # file we look for in our success check already exists by that
    # point. The actual pilot then can't extract its embedded
    # tarball, glidein_startup.sh exits with `tar: Error is not
    # recoverable`, and we have a silent failure. Fix: do the append
    # ourselves in binary mode.
    import tarfile  # noqa: E402
    from glideinwms.creation.lib import cgWConsts  # noqa: E402
    sys.path.insert(0, REF_GLIDEINWMS_PARENT)
    startup_path = os.path.join(work_dir, "glidein_startup.sh")
    if os.path.exists(startup_path):
        # If create_glidein bailed before writing "exit 0\n#EOF\n"
        # we'd need to also write that; in practice it always writes
        # those 12 bytes successfully and then dies on the binary
        # copy. Detect the broken state by checking total size: a
        # bare script ends with "exit 0\n#EOF\n" duplicated (the
        # second one being create_glidein's failed append marker).
        # Either way, the safe move is: locate the LAST "#EOF\n"
        # boundary and append the tarball right after it.
        tar_tmp = os.path.join(work_dir, ".tar_utils.tar.gz")
        with tarfile.open(tar_tmp, "w:gz", dereference=True) as tar_utils:
            for util_file in cgWConsts.STARTUP_FILE_PAYLOAD:
                util_path = os.path.join(cgWConsts.WEB_BASE_DIR, util_file)
                tar_utils.add(util_path, arcname=os.path.basename(util_path))
        with open(startup_path, "ab") as st_file:
            with open(tar_tmp, "rb") as tar_utils:
                st_file.write(tar_utils.read())
        os.unlink(tar_tmp)

    # Emit the PKIX public key from the generated rsa.key.
    from glideinwms.lib import pubCrypto  # noqa: E402

    priv = pubCrypto.RSAKey(key_fname=os.path.join(root, "work-dir", "rsa.key"))
    sys.stdout.buffer.write(priv.PubRSAKey().get())


REF_GLIDEINWMS_PARENT = "/workspaces/htgoose/reference"

if __name__ == "__main__":
    main()
