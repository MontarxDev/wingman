# AC-7 VM harness

No host sudo. One guest at a time. QEMU is the copy under `QROOT` (`~/wingman-test/qroot`), not `PATH`.

Guests are capped at 2 vCPU and 6G RAM (`AC7_SMP` defaults to 2, `AC7_MEM_MB` defaults to 6144). The script refuses a larger size before it looks for QEMU. 4 vCPU / 8G knocked the Omarchy host offline. Set `AC7_MEM_MB=4096` when someone is using that PC.

`fetch_images.sh` downloads only when `hostname` is `omarchy` and `whoami` is `davis`. Debian 13 is the pinned build in that script, not `latest/`. The harness does not download SkillSpector wheels (`WINGMAN_FORBID_WHEEL_FETCH=1`).

`AC7_TIMEOUT_SECONDS` defaults to 1140. On expiry the script prints `HOLD`, copies whatever evidence it can, and cleans up.

Mint's installer has opened a graphical session and then not written the disk. QEMU is started with `-display none`, so there is nowhere for that UI to run.
