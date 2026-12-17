# Security profiles

## `seccomp.json`: Bayora's system-call filter

Every Bayora container (gateway, defense runner, model, notary, both team
toolboxes and both decoys) runs with `seccomp.json`. It is generated, never
edited by hand:

```bash
python3 tools/make_seccomp.py   # docker-default.json -> seccomp.json
```

It starts from **Docker's default profile** (`docker-default.json`, copied
unchanged from [moby](https://github.com/moby/moby), commit `46c580e`,
16 Dec 2026, Apache License 2.0) and removes what our services never use:

| Removed | Why |
| --- | --- |
| `ptrace` | read or change another process's memory and registers |
| `process_vm_readv`, `process_vm_writev` | read or write another process's memory directly |
| `vmsplice` | used in several kernel privilege-escalation exploits |
| `name_to_handle_at` | half of the "shocker" container escape |
| 25 rare socket families (CAN, TIPC, RDS, KCM, XDP, Bluetooth, ...) | rare kernel code where many socket exploits were found |

Kept socket families: `AF_UNIX`, `AF_INET`, `AF_INET6`, `AF_NETLINK`.
Nothing is ever added to Docker's list; a unit test checks that, and that the
committed file matches the generator.

**Tests:** T16 runs `probe.py syscalls` inside the Red container and expects
`EPERM` for every removed call. Under Docker's default profile the same probe
gets `ptrace=OK process_vm_readv=OK` and different errors for the rest, so
the test can tell the two profiles apart.

**Not covered:** the optional Ollama container (`docker-compose.ollama.yml`)
still uses Docker's default profile, because the stricter one has not been
verified against Ollama's runtime yet.

## Attribution

`docker-default.json` is © Docker, Inc. and the Moby project contributors,
licensed under the Apache License, Version 2.0
(https://www.apache.org/licenses/LICENSE-2.0). `seccomp.json` is a modified
version of it, changed as described above.
