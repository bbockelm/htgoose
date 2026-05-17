"""Generate a GlideinWMS-shaped rsa.key in the given factory work-dir
and emit the matching PUBLIC key as a PEM blob on stdout.

Invoked by Go test setup via os/exec. We deliberately use the same
`glideinwms.lib.pubCrypto.RSAKey.new() / save() / PubRSAKey().get()`
calls a real factory uses at boot — so the byte layout of rsa.key
matches what `glideFactory.py` writes, and the public PEM we emit is
the same `-----BEGIN PUBLIC KEY-----` (PKIX) shape the factory
publishes in its `glidefactory` ad's PubKeyValue attribute.

Usage:  setup_rsa_key.py <factory-work-dir> [key_length]

Stdout:
  PEM-encoded PKIX public key, ready to feed into htgoose's
  groups.ParseFactoryPubKey.
"""
import os
import sys


def main():
    if len(sys.argv) < 2:
        print("usage: setup_rsa_key.py <work-dir> [key_length]", file=sys.stderr)
        sys.exit(2)
    work_dir = sys.argv[1]
    key_length = int(sys.argv[2]) if len(sys.argv) >= 3 else 2048
    if not os.path.isdir(work_dir):
        print(f"work-dir does not exist: {work_dir}", file=sys.stderr)
        sys.exit(2)

    from glideinwms.lib import pubCrypto  # noqa: E402

    key_path = os.path.join(work_dir, "rsa.key")
    priv = pubCrypto.RSAKey()
    # M2Crypto's RSA.gen_key prints progress dots to fd 1 directly
    # (not via Python's print) — they corrupt our stdout-emitted PEM.
    # Redirect fd 1 to fd 2 for the duration of gen_key, then restore.
    saved_fd = os.dup(1)
    try:
        os.dup2(2, 1)
        priv.new(key_length=key_length)
    finally:
        os.dup2(saved_fd, 1)
        os.close(saved_fd)
    priv.save(key_path)
    # rsa.key gets mode 0600 from M2Crypto's save; double-check so a
    # CI failure surfaces immediately rather than during the daemon's
    # security-check loop.
    os.chmod(key_path, 0o600)

    sys.stdout.buffer.write(priv.PubRSAKey().get())


if __name__ == "__main__":
    main()
