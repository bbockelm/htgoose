"""Real-glideinwms factory-side decryption of a glideclient ad.

The Go integration test pipes a JSON object representing the ad's
classad attributes on stdin (everything htgoose's BuildGlideClientAd
wrote into the ad, as a flat string→string map). This script then
runs THE actual code path `factory/glideFactoryInterface.py:findGroupWork`
uses to extract per-frontend params:

  1. Load the factory's private RSA key from <work-dir>/rsa.key.
  2. `priv.extract_sym_key(ReqEncKeyCode)` recovers the per-request
     AES-256-CBC symmetric key the frontend chose.
  3. `sym.decrypt_hex(GlideinEncParamX)` reverses each encrypted
     param back to plaintext.

We emit the recovered ReqEncIdentity + every decrypted GlideinEncParam*
as a JSON object on stdout. The Go test then asserts the IDTOKEN and
SciToken sentinels round-trip — proving the bytes htgoose generated
are what real GlideinWMS code accepts.

Usage:  decrypt_glideclient.py <factory-work-dir>
Stdin:  {"ReqEncKeyCode": "<hex>", "ReqEncIdentity": "<hex>",
         "GlideinEncParam<name>": "<hex>", ...}
Stdout: {"__identity__": "<plain>",
         "<name>": "<plain>", ...}
"""
import json
import os
import sys


def main():
    if len(sys.argv) < 2:
        print("usage: decrypt_glideclient.py <work-dir>", file=sys.stderr)
        sys.exit(2)
    work_dir = sys.argv[1]
    key_path = os.path.join(work_dir, "rsa.key")
    if not os.path.exists(key_path):
        print(f"rsa.key missing at {key_path}", file=sys.stderr)
        sys.exit(2)

    from glideinwms.lib import pubCrypto, symCrypto  # noqa: E402

    ad = json.load(sys.stdin)
    if "ReqEncKeyCode" not in ad:
        print("ReqEncKeyCode missing from ad", file=sys.stderr)
        sys.exit(2)

    # Reproduce factory/glideFactoryConfig.py's `extract_sym_key`
    # exactly: RSA-decrypt the hex-encoded key_iv_code, then hand the
    # resulting "cypher:…,key:…,iv:…" string to AutoSymKey so the
    # cipher choice is recovered from the wire format itself.
    priv = pubCrypto.RSAKey(key_fname=key_path)
    sym_key_code = priv.decrypt_hex(ad["ReqEncKeyCode"])
    sym_key = symCrypto.AutoSymKey(sym_key_code)

    out = {}
    if "ReqEncIdentity" in ad:
        out["__identity__"] = sym_key.decrypt_hex(ad["ReqEncIdentity"]).decode("utf-8")

    prefix = "GlideinEncParam"
    for name, value in ad.items():
        if not name.startswith(prefix):
            continue
        out[name[len(prefix):]] = sym_key.decrypt_hex(value).decode("utf-8")

    json.dump(out, sys.stdout)


if __name__ == "__main__":
    main()
