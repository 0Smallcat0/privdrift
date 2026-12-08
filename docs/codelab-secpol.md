# Codelab: confine a QNX 8.0 resource manager with a security policy

You will take a small resource manager from "runs with whatever it asks for" to
"runs under a security policy that QNX enforces", and see exactly what the
kernel does when a new version asks for more.

**Time:** about 45 minutes. **Level:** you can build a C program with `qcc`.

**You will learn to**

* drop start-up privileges with a derived type (`secpol_transition_type`);
* let `secpolgenerate` observe a running system and read the rules it learns;
* build an image that enforces the policy with `mkqnximage --secpol=develop`;
* find what was refused, and accept a change after reviewing it.

## 0. What you need

* QNX SDP 8.0 (free non-commercial licence through QNX Everywhere), including
  the security policy packages (`secpolgenerate`, `secpolcompile`).
* A Linux host, or Windows with WSL 2, with `qemu-system-x86_64`.
* Python 3.10 or later and `git`.

```sh
git clone https://github.com/0Smallcat0/privdrift
cd privdrift
python -m pip install .
source ~/qnx800/qnxsdp-env.sh      # Windows: call qnxsdp-env.bat
ssh-keygen -t ed25519 -N "" -f ~/.ssh/qnxlab
```

On Windows, run `make`, `build_image.py` and `privdrift` in the SDP command
prompt, and run `run-qemu.sh` and `ssh` inside WSL.

## 1. The service

`demo/vsig/vsigd.c` serves vehicle signals at `/dev/vsig`. A client's `read()`
is a QNX message to this process. The core is the usual resource manager:

```c
dispatch_t *dpp = dispatch_create_channel(-1, DISPATCH_FLAG_NOLOCK);
iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
io_funcs.read = vsig_read;
iofunc_attr_init(&vsig_attr, S_IFCHR | 0444, NULL, NULL);
resmgr_attach(dpp, NULL, "/dev/vsig", _FTYPE_ANY, 0, &connect_funcs, &io_funcs, &vsig_attr);
```

The line that matters for least privilege comes right after the attach:

```c
#include <secpol/secpol.h>

/* Start-up work is done: switch to the derived "run" type. */
if (secpol_transition_type(NULL, NULL, 0) != 0 && errno != ENOTSUP) {
    perror("vsigd: secpol_transition_type");
}
```

Registering a path needs privileges that serving reads does not. After the
transition the process runs as `vsigd_t__run`, and the start-up privileges stay
behind in `vsigd_t`. Link with `-lsecpol`.

```sh
make -C demo/vsig
```

This builds `vsigd-v1` (release 1.0), `vsigd-v2` (a feature branch), a client
`vsig-dash` and a helper `vsig-upload`.

## 2. Boot an image that observes

```sh
python vm/build_image.py open --secpol open --ssh-ident ~/.ssh/qnxlab.pub
vm/run-qemu.sh vm/images/open 2222 start
```

`--secpol=open` starts `secpolgenerate` and restricts nothing. Log in:

```sh
ssh -i ~/.ssh/qnxlab -p 2222 root@127.0.0.1
```

(Windows: use the `ssh` inside WSL.)

## 3. Watch one feature at a time

On the target, forget what has been seen so far, start the service under its
type and a non-root user, and read it:

```sh
secpolgenerate -C clear used && secpolgenerate -C clear errors
on -T vsigd_t -u 120:120 /system/bin/vsigd-v1 </dev/null >/dev/null 2>&1 &
waitfor /dev/vsig 5
on -T vsig_dash_t -u 121:121 /system/bin/vsig-dash 3
grep vsig /dev/secpolgenerate/policy
```

`on -T <type>` chooses the security type. In the output, look for:

* `allow_attach vsigd_t { /dev/vsig };` the path the service may register;
* `allow vsigd_t self:ability { ... }` the abilities it used while starting,
  including `pathspace` and `settypeid:vsigd_t__run`;
* `derive_type vsigd_t run vsigd_t__run;` the type it moves to;
* `channel_connect:vsigd_t` under `vsig_dash_t`: the client may connect to the service.

Stop the service with `slay -f vsigd-v1`.

`privdrift capture` runs the same cycle for a whole test plan and saves one
snapshot per phase. A plan is one `name: command` per line
(`demo/vsig/phases-v1.txt`). From the host:

```sh
T="ssh -i $HOME/.ssh/qnxlab -o StrictHostKeyChecking=no -p 2222 root@127.0.0.1"
privdrift capture --target "$T" --phases demo/vsig/phases-v1.txt --out run/v1
privdrift capture --target "$T" --phases demo/vsig/phases-v2.txt --out run/v2
vm/run-qemu.sh vm/images/open 2222 stop
```

On Windows pass `--target "wsl.exe -d Ubuntu -- ssh ..."`.

## 4. Enforce the release 1.0 policy

`demo/vsig/system-baseline.policy` is the reviewed policy for release 1.0: the
boot policy plus what the 1.0 phases needed. Build it into a new image:

```sh
python vm/build_image.py enforce-v1 --secpol develop \
    --policy demo/vsig/system-baseline.policy --ssh-ident ~/.ssh/qnxlab.pub
vm/run-qemu.sh vm/images/enforce-v1 2223 start
```

`--secpol=develop` enforces the rules, and `secpolgenerate` records each
refusal. Now run the **feature branch** on it:

```sh
privdrift capture --target "${T/2222/2223}" --phases demo/vsig/phases-v2.txt --out run/enf-v2
```

`vsigd-v2` was changed to add a debug node and hardware timestamps. The kernel
refuses both:

```
vsigd: resmgr_attach /dev/vsig-debug: Permission denied
vsigd: mmap_device_memory HPET: Operation not permitted
```

The service keeps running and reports `hpet_period_fs=0`. A quiet wrong value
is why you want to catch this before release. On the target the refusals, and
the rules that would allow them, are in `/dev/secpolgenerate/errors`.

```sh
vm/run-qemu.sh vm/images/enforce-v1 2223 stop
```

## 5. Review the change

```sh
privdrift diff demo/vsig/system-baseline.policy --phases run/v2 --types "vsig*"
```

The gate fails with exit code 1 and lists each widening by tier and by the test
phase that needed it. The two critical ones are about `mem_phys`
0xfed00000-0xfed00fff: `vsigd_t` can now map device registers, and the root
login can reach them by switching to `vsigd_t`.

For each line ask: does the feature need it, can it be narrower, and can it
move to a type that lives only during start-up?

## 6. Accept and enforce again

When the review says yes, write the new baseline. privdrift compiles it with
`secpolcompile`, so what you commit is what QNX loads:

```sh
privdrift accept demo/vsig/system-baseline.policy --phases run/v2 \
    --types "vsig*" --out accepted.policy
python vm/build_image.py enforce-accepted --secpol develop \
    --policy accepted.policy --ssh-ident ~/.ssh/qnxlab.pub
vm/run-qemu.sh vm/images/enforce-accepted 2224 start
privdrift capture --target "${T/2222/2224}" --phases demo/vsig/phases-v2.txt --out run/accepted
privdrift diff accepted.policy --phases run/accepted --types "vsig*" --denials fail
vm/run-qemu.sh vm/images/enforce-accepted 2224 stop
```

Every phase runs and the gate prints `PASS`.

## No SDP at hand?

Steps 5 and 6 replay on any machine from snapshots captured on QNX 8.0 and kept
in the repository: use `--phases evidence/2026-11-05-vsig/v2`.

## What to try next

* Add your own phase to `demo/vsig/phases-v2.txt` and see which rules it brings.
* Change the image instead of the program (`-- --cryptodev=yes` on
  `build_image.py`) and capture with `--boot` to see what the system services
  need.
* Put the gate in CI: `.github/workflows/privdrift.yml` is a two-job example.
