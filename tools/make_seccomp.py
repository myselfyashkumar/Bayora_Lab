"""Build Bayora's seccomp profile from Docker's default profile.

  python3 tools/make_seccomp.py     -> writes security/seccomp.json

Docker's default profile (security/docker-default.json, copied from moby,
Apache-2.0) already blocks most dangerous system calls. Bayora removes a few
more that our services never need and that container-escape and kernel
exploits have relied on. Each removal is listed below with its reason, and
tests T16 check that they are really blocked inside the Red container.
"""
import copy
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "security", "docker-default.json")
OUT = os.path.join(ROOT, "security", "seccomp.json")

# System calls removed from the always-allowed list, and why.
REMOVED = {
    "ptrace": "read or change another process's memory and registers",
    "process_vm_readv": "read another process's memory directly",
    "process_vm_writev": "write another process's memory directly",
    "vmsplice": "used in several kernel privilege-escalation exploits",
    "name_to_handle_at": "with open_by_handle_at, the 'shocker' container escape",
}

# Socket address families we keep: AF_UNIX/AF_INET (and AF_UNSPEC), AF_INET6,
# and AF_NETLINK (glibc uses it to look up network interfaces). Docker allows
# about 25 more (CAN, TIPC, RDS, KCM, XDP, Bluetooth, ...); rare families are
# where many kernel socket exploits have been found, and nothing here uses them.
KEEP_SOCKET_FAMILIES = {10, 16}  # plus the "< 3" rule (0, 1, 2) kept as is
LT, EQ = "SCMP_CMP_LT", "SCMP_CMP_EQ"


def socket_rule_kept(rule):
    (arg,) = rule["args"]
    if arg["index"] != 0:
        return True
    if arg["op"] == LT and arg["value"] == 3:
        return True
    return arg["op"] == EQ and arg["value"] in KEEP_SOCKET_FAMILIES


def build(profile):
    out = copy.deepcopy(profile)
    rules = []
    for rule in out["syscalls"]:
        if rule["action"] == "SCMP_ACT_ALLOW":
            if rule["names"] == ["socket"] and not socket_rule_kept(rule):
                continue
            rule["names"] = [n for n in rule["names"] if n not in REMOVED]
            if not rule["names"]:
                continue
        rules.append(rule)
    out["syscalls"] = rules
    return out


def main():
    with open(SRC) as f:
        profile = json.load(f)
    with open(OUT, "w") as f:
        json.dump(build(profile), f, indent=1)
        f.write("\n")
    print("wrote", os.path.relpath(OUT, ROOT))


if __name__ == "__main__":
    main()
