# AC-7 VM harness

Run these on the Omarchy host as `davis`. There is no host sudo. QEMU is `$QROOT/usr/bin` (`QROOT` defaults to `~/wingman-test/qroot`), and `qemu-img` needs `LD_LIBRARY_PATH=$QROOT/usr/lib` (the scripts set that for their own QEMU calls). The SSH key is `~/wingman-test/vm/key`. One guest at a time. Ubuntu 26.04 is deferred and is not tested.

Guests are capped at 2 vCPU and 6G RAM (`AC7_SMP` defaults to 2, `AC7_MEM_MB` defaults to 6144). The script refuses a larger size. Set `AC7_MEM_MB=4096` when someone is using the Omarchy PC. 4 vCPU / 8G is not allowed; that size knocked the host offline.

`fetch_images.sh` prints `hostname` and `whoami` first. A real download runs only when those are `omarchy` and `davis`. `--dry-run` still prints them, then HEADs the images and downloads only the checksum files.

## Order

```sh
tests/ac7/fetch_images.sh                 # P0
tests/ac7/vm.sh base debian13             # P1
tests/ac7/vm.sh base mint223              # P2
tests/ac7/vm.sh test ubuntu2404 DEB SHA tests.tgz   # T1
tests/ac7/vm.sh test debian13   DEB SHA tests.tgz   # T2
tests/ac7/vm.sh test mint223    DEB SHA tests.tgz   # T3
tests/ac7/vm.sh cleanup
```

`DEB` is a `wingman_*.deb`. `SHA` is its sha256. The script refuses the file when the hash does not match. `tests.tgz` is a source tarball of this repo at the same SHA (`git archive --format=tar.gz -o tests.tgz HEAD`) so the guest has `tests/test_rc8.py` and the files that test imports. Ubuntu T1 overlays the verified cloud image and a NoCloud seed. It does not use `~/wingman-test/vm/disk.qcow2`.

Images land in `~/wingman-test/vm/ac7` (`AC7_DIR`). Debian 13 is pinned to build `20261103-2651` (`DEBIAN_BUILD_ID`). The Debian `latest/` directory is not used. A finished base is kept; `vm.sh cleanup` deletes test overlays and stops only the QEMU and seed-server PIDs recorded for this run, after checking `/proc/PID/cmdline`.

`AC7_TIMEOUT_SECONDS` defaults to 1140 (19 minutes). On expiry the script prints `HOLD`, copies whatever evidence it can, and cleans up.

`AC7_WHEELS` defaults to `${AC7_DIR}/wheels` (`~/wingman-test/vm/ac7/wheels`). Before the canonical scan, the host checks every filename and sha256 in the extracted source's `supply/skillspector.lock.json` against that directory. A missing file or a bad hash stops the run. Extra files stay on the host and are not copied. Only the locked files are copied to `~/ac7-src/supply/wheels` and checked again there. The harness does not download wheels. `WINGMAN_FORBID_WHEEL_FETCH` stays set.

A scan-only rerun skips the venv, Playwright, and the wizard. It still installs the package, stages the locked wheels, runs `sudo wingman status`, and runs the canonical scan:

```sh
tests/ac7/vm.sh scan debian13 DEB SHA tests.tgz
```

## What the guest runs

The package install is one apt call: `sudo apt-get install -y python3-venv python3-pip ./wingman_*.deb`. Before that, the guest receives `/etc/wingman/setup.env` mode 0600 with the same lines as `tests/e2e_deb.sh`. Those flags make this an e2e-mode install (`WINGMAN_E2E`, `WINGMAN_SKIP_FIREWALL`, `WINGMAN_SKIP_GPU`). `vm.sh test` then builds `/opt/wingman-e2e-venv`, installs Playwright and Chromium, and runs `sudo /opt/wingman-e2e-venv/bin/python tests/e2e_wizard.py`. A non-zero setup result fails the run. `vm.sh scan` skips those three steps. Step start and end times are in `setup-steps.txt`.

The scan is:

```sh
sudo WINGMAN_EVIDENCE_DIR=/tmp/wm-evidence python3 -u -m unittest -v \
  tests.test_rc8.SkillImageTests.test_the_image_scans_the_canonical_bad_directory_as_uid_65532
```

A passing scan reports a score of at least 81, severity `CRITICAL`, recommendation `DO_NOT_INSTALL`, engine `2.13.0`, and no LLM. Evidence (os-release, uname, exit codes, status, scan log, scan JSON tarball, serial log) is written under `~/wingman-test/vm/ac7/evidence`.

## Known gaps

The Mint preseed is best effort. The live P2 run on 2026-11-14 fetched the preseed and then sat idle with an empty disk until the 19-minute HOLD; the serial log was empty because the kernel command line had no `console=ttyS0`. The preseed answers the write-new-label prompt on both `d-i` and `ubiquity`, and the install boot includes a serial console. A 2026-11-14 rerun with those changes still HOLDed: the live CD fetched the preseed, started `ubiquity.service`, then opened a graphical session for the live user and a serial login prompt, and never wrote the disk. QEMU uses `-display none`, so the default GTK frontend has nowhere to run. The boot now sets `ubiquity/frontend=noninteractive`. Test overlays are created at 40G, matching the Debian and Mint bases, so an Ubuntu cloud image (about 3.5G) can install Playwright, Docker, and the locked wheels. The first-boot cloud-init on those images grows the root filesystem. The scan unittest needs Docker in the guest; the cloud images do not install it.
