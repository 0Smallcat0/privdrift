"""What each QNX 8.0 ability lets a process do, and how much review a new
grant of it deserves.

Descriptions summarise the "Abilities" table of the QNX OS 8.0 System
Security Guide (com.qnx.doc.security.system/topic/manual/abilities.html).
``privileged`` is that table's "Privileged?" column.  The review tier is this
tool's own judgement:

* ``critical`` -- reaches hardware, kernel or other processes' memory, or
  changes who enforces security; a new grant should get security sign-off.
* ``elevated`` -- privileged per QNX but narrower in effect.
* ``routine``  -- not privileged per QNX.
"""
from __future__ import annotations

from dataclasses import dataclass

DOC = "https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/abilities.html"


@dataclass(frozen=True)
class AbilityInfo:
    name: str
    privileged: bool
    tier: str
    does: str
    subrange: str = ""


_T = [
    # name, privileged, tier, what it controls, subrange meaning
    ("able_create", True, "elevated", "allocate permanent IDs for new custom abilities", ""),
    ("able_priv", True, "critical", "re-enable a denied privileged ability or add subranges to it", ""),
    ("channel_connect", True, "elevated", "connect to channels of other processes whose type is not 0 (message passing to servers)", "channel types"),
    ("child_newapp", True, "elevated", "give a child process a new application ID", ""),
    ("chroot", True, "elevated", "change root directory (subrange 1: escape the current root)", "0 or 1"),
    ("clockset", True, "critical", "set the system clock", "times (ns)"),
    ("confset", True, "elevated", "set configuration strings via confstr()", "_CS_* names"),
    ("connection", True, "elevated", "send pulses to channels of processes with a different user ID", ""),
    ("cpumode", True, "elevated", "change CPU power-management mode", "modes"),
    ("default_timer_tolerance", True, "elevated", "set another process's default timer tolerance", ""),
    ("event", True, "elevated", "trigger privileged system-wide events", "trigger bits"),
    ("fork", False, "routine", "create processes with fork()", ""),
    ("getid", True, "elevated", "read group/session IDs of processes outside its session", ""),
    ("high_resolution_timer", True, "elevated", "set timer tolerance below the clock period", ""),
    ("hyp", True, "critical", "reserved for the hypervisor", ""),
    ("interrupt", True, "critical", "attach to hardware interrupts", "interrupt sources"),
    ("io", True, "critical", "obtain I/O privilege (port I/O, privileged CPU instructions)", "0 = level 1, 1 = level 2"),
    ("mac_policy", True, "critical", "change the security policy procnto enforces", ""),
    ("map_fixed", False, "routine", "mmap() at fixed virtual addresses", "virtual addresses"),
    ("mem_add", True, "critical", "add physical memory to the system", "physical addresses"),
    ("mem_lock", True, "elevated", "lock memory with mlock()/mlockall()", "virtual addresses"),
    ("mem_peer", True, "critical", "manipulate a peer process's memory", "peer user IDs"),
    ("mem_phys", True, "critical", "map physical memory / device registers", "physical addresses"),
    ("mem_special", True, "critical", "call shm_ctl_special()", ""),
    ("mountifs", True, "elevated", "mount secondary image filesystems", ""),
    ("msg_queue", True, "elevated", "create kernel message queues", ""),
    ("pathspace", True, "elevated", "add names to the pathname space (resmgr_attach, procmgr symlinks)", ""),
    ("path_trust", True, "critical", "mark filesystems as trusted for execution (pathtrust)", ""),
    ("pgrp", False, "routine", "set its process group", "process IDs"),
    ("power", True, "elevated", "set power-management parameters", ""),
    ("priority", True, "elevated", "run threads above the unprivileged priority limit", "priorities"),
    ("privreg", True, "critical", "read/write privileged CPU registers of a process", ""),
    ("prot_exec", False, "routine", "map files executable (PROT_EXEC without PROT_WRITE)", "virtual addresses"),
    ("prot_write_and_exec", False, "elevated", "create writable+executable mappings", "virtual addresses"),
    ("public_channel", False, "routine", "create public channels (resource managers, name_attach)", ""),
    ("rconstraint", False, "routine", "operate without resource-constraint thresholds", ""),
    ("reboot", True, "critical", "reboot the system", ""),
    ("rlimit", True, "elevated", "raise hard resource limits", "RLIMIT_* ids"),
    ("rlimit_peer", True, "elevated", "change resource limits of other processes", "user IDs"),
    ("rsrcdbmgr", True, "elevated", "manipulate the resource database (I/O, IRQ, memory ranges)", ""),
    ("sandbox", True, "elevated", "not used", ""),
    ("schedule", True, "elevated", "get/set scheduling of processes with other user IDs", ""),
    ("server_monitor", True, "elevated", "register for unresponsive-server notifications", ""),
    ("session", True, "elevated", "change a terminal's process group or signal session members", "session IDs"),
    ("setgid", True, "elevated", "change real/effective group ID", "group IDs"),
    ("settypeid", True, "elevated", "spawn or transition to another security type", "type names"),
    ("setuid", True, "elevated", "change real/effective user ID", "user IDs"),
    ("sigev_thread", False, "routine", "use SIGEV_THREAD sigevents", ""),
    ("signal", True, "elevated", "signal processes with a different user ID", "signals"),
    ("spawn", False, "routine", "spawn or exec processes", ""),
    ("spawn_setgid", True, "elevated", "set a child's group ID in posix_spawn()", "group IDs"),
    ("spawn_setuid", True, "elevated", "set a child's user ID in posix_spawn()", "user IDs"),
    ("srandom", True, "elevated", "query kernel entropy with SysSrandom()", ""),
    ("swap", True, "critical", "configure the memory swapper", ""),
    ("trace", True, "critical", "control the kernel tracing subsystem", ""),
    ("umask", True, "elevated", "change umask of processes with another user ID", ""),
    # Non-privileged, and on QNX 8.0 a type with no rule for it still ran
    # binaries from an untrusted /system with pathtrust on
    # (evidence/2026-11-05-configs/enforce-pathtrust), so a new grant changes nothing.
    ("untrusted_exec", False, "routine", "execute files from untrusted filesystems when pathtrust is on (non-privileged)", ""),
    ("wait", True, "elevated", "wait on children with a different user ID", "child process IDs"),
    ("xprocess_able", True, "critical", "change the abilities of another process", ""),
    ("xprocess_debug", True, "critical", "debug other processes (write /proc/pid/as, ctl)", "user IDs"),
    ("xprocess_mem_read", True, "critical", "read other processes' memory (/proc/pid/as)", "user IDs"),
    ("xprocess_query", True, "elevated", "query other processes' /proc info and timers", "user IDs"),
    # custom (dynamic) abilities documented by QNX
    ("iofunc/chown", True, "critical", "chown files to other users/groups regardless of ownership", ""),
    ("iofunc/dup", True, "critical", "duplicate any process's file descriptor", ""),
    ("iofunc/exec", True, "critical", "bypass POSIX permissions/ACLs for directory search and execute", ""),
    ("iofunc/read", True, "critical", "open files for read that permissions/ACLs prohibit", ""),
    ("network/privport", True, "elevated", "bind privileged (low) ports", ""),
    ("network/rawsocket", True, "elevated", "open raw IP sockets", ""),
    ("network/reuseport", True, "elevated", "share a port bound by another user", ""),
    ("network/ipsec", True, "critical", "administer IPsec", ""),
    ("network/admin", True, "critical", "configure interfaces and the network stack", ""),
    ("network/jailroot", True, "unknown", "io-sock custom ability; not described in the QNX 8.0 documentation", ""),
    ("vfs/mount-blk", True, "elevated", "mount/unmount block filesystems", ""),
    ("vfs/fs-control", True, "elevated", "DCMD_FSYS_CTL (internal)", ""),
    ("vfs/pregrow", True, "elevated", "pre-grow files (DCMD_FSYS_PREGROW_FILE)", ""),
    ("vfs/relearn", True, "elevated", "force block/filesystem relearn", ""),
    ("vfs/stats-clear", True, "elevated", "read/clear filesystem statistics", ""),
    ("smmu/attach", True, "elevated", "connect to the SMMU manager", ""),
    ("smmu/target", True, "critical", "use SMF_TARGET with smmu_mapping_add()", ""),
    ("fsevmgr/qnxext", True, "elevated", "listen for QNX extended inotify events", ""),
    # policy-language keywords that act like abilities
    ("gain_priv", True, "elevated", "may gain these privileges by switching to another type (secpolcompile demands this declaration)", "ability names"),
    ("default_priv", True, "critical", "receive procnto's default abilities instead of an explicit list", ""),
]

CATALOG: dict[str, AbilityInfo] = {n: AbilityInfo(n, p, t, d, s) for n, p, t, d, s in _T}

TIER_ORDER = {"critical": 0, "elevated": 1, "routine": 2, "unknown": 1}


def info(name: str) -> AbilityInfo:
    if name in CATALOG:
        return CATALOG[name]
    # Unknown custom ability: treat as privileged until someone says otherwise.
    return AbilityInfo(name, True, "unknown", "custom ability not in the QNX 8.0 catalog")


ROOT_IDS = {"setuid", "setgid", "spawn_setuid", "spawn_setgid"}
