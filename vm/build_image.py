"""Build a QNX 8.0 x86_64 QEMU image for the privdrift demo with mkqnximage.

Run it from a shell where the SDP environment is set (qnxsdp-env.sh on Linux,
qnxsdp-env.bat on Windows), after `make -C demo/vsig`:

    python vm/build_image.py open --secpol open --ssh-ident ~/.ssh/id_ed25519.pub
    python vm/build_image.py enforce-v1 --secpol develop \
        --policy demo/vsig/system-baseline.policy --ssh-ident ~/.ssh/id_ed25519.pub
    python vm/build_image.py open-cryptodev --secpol open \
        --ssh-ident ~/.ssh/id_ed25519.pub -- --cryptodev=yes

--secpol open     secpolgenerate observes everything and restricts nothing
                   (used by `privdrift capture` to learn what each phase needs)
--secpol develop   types are restricted to --policy; secpolgenerate logs each
                   refusal to /dev/secpolgenerate/errors

The image is written to vm/images/<name>/ (mkqnximage keeps one image per
directory); boot it with vm/run-qemu.sh.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

VM = Path(__file__).resolve().parent
REPO = VM.parent
DEMO_BIN = REPO / "demo" / "vsig" / "build" / "x86_64"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("name", help="image directory under vm/images/")
    ap.add_argument("--secpol", choices=["open", "develop", "secure"], required=True)
    ap.add_argument("--policy", help="policy source to compile into the image (needed for develop/secure)")
    ap.add_argument("--ssh-ident", required=True, help="public key allowed to log in as root")
    ap.add_argument("extra", nargs="*", metavar="OPTION",
                    help="further mkqnximage options after --, e.g. -- --cryptodev=yes")
    a = ap.parse_args(argv)
    bad = [o for o in a.extra if not o.startswith("--") or "=" not in o]
    if bad:
        sys.exit(f"build_image: extra mkqnximage options look like --name=value, not {bad}")

    if not os.environ.get("QNX_HOST"):
        sys.exit("build_image: QNX_HOST is not set; source qnxsdp-env first")
    if a.secpol != "open" and not a.policy:
        sys.exit("build_image: --secpol develop/secure needs --policy")
    missing = [n for n in ("vsigd-v1", "vsigd-v2", "vsig-dash", "vsig-upload") if not (DEMO_BIN / n).exists()]
    if missing:
        sys.exit(f"build_image: build the demo first (make -C demo/vsig); missing {', '.join(missing)}")

    img = VM / "images" / a.name
    snip = img / "local" / "snippets"
    snip.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(VM / "snippets" / "ifs_env.custom", snip / "ifs_env.custom")
    tmpl = (VM / "snippets" / "system_files.custom.in").read_text(encoding="utf-8")
    (snip / "system_files.custom").write_text(tmpl.replace("@DEMO@", DEMO_BIN.as_posix()), encoding="utf-8")

    _host_keys(img / "local" / "misc_files")

    opts = ["--type=qemu", "--arch=x86_64", f"--secpol={a.secpol}",
            f"--policy={Path(a.policy).resolve().as_posix() if a.policy else 'none'}",
            f"--ssh-ident={Path(a.ssh_ident).expanduser().resolve().as_posix()}",
            f"--hostname={a.name}", *a.extra, "--build"]
    print(f"build_image: mkqnximage {' '.join(opts)}  (in {img})", file=sys.stderr)
    # mkqnximage is a shell script; on Windows the SDP environment provides the shell for it
    r = subprocess.run(" ".join(["mkqnximage"] + opts), cwd=img, shell=True)
    if r.returncode == 0 and not (img / "output" / "disk-qemu.vmdk").exists():
        print("build_image: mkqnximage reported success but output/disk-qemu.vmdk is missing", file=sys.stderr)
        return 1
    return r.returncode


def _host_keys(misc: Path) -> None:
    """Make the image's SSH host keys unless they exist.

    mkqnximage does this with the first ssh-keygen on PATH and skips existing
    keys.  Started from Git Bash on Windows, the SDP's shell runs Git's
    ssh-keygen, which loses the empty passphrase argument and prompts; no keys
    are made and the image generates them on first boot instead: a different
    boot, which privdrift reports as a change of the boot policy (iofunc/chown
    for root).  Called here with an argument list, no shell is involved."""
    misc.mkdir(parents=True, exist_ok=True)
    keygen = shutil.which("ssh-keygen")
    for kind in ("rsa", "ed25519"):
        key = misc / f"ssh_host_{kind}_key"
        if key.exists():
            continue
        if not keygen:
            sys.exit("build_image: ssh-keygen not found; it makes the image's SSH host keys")
        subprocess.run([keygen, "-q", "-t", kind, "-N", "", "-C", "", "-f", str(key)],
                       check=True, stdin=subprocess.DEVNULL)


if __name__ == "__main__":
    raise SystemExit(main())
