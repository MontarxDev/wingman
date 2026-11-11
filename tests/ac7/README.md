# AC-7 VM harness

Run these on the Omarchy host as `davis`. There is no host sudo. QEMU is `$QROOT/usr/bin` (`QROOT` defaults to `~/wingman-test/qroot`), and `qemu-img` needs `LD_LIBRARY_PATH=$QROOT/usr/lib` (the scripts set that for their own QEMU calls). The SSH key is `~/wingman-test/vm/key`. One guest at a time. Ubuntu 26.04 is deferred and is not tested.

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

## What the guest runs

The package install is `sudo apt-get install -y ./wingman_*.deb`. Before that, the guest receives the same `/etc/wingman/setup.env` as `tests/e2e_deb.sh` (`WINGMAN_E2E=1` and the firewall, GPU, and wheel-fetch skips). The guided setup driver is `tests/e2e_wizard.py`. It runs only when the guest can import Playwright; otherwise the step is recorded as skipped and `sudo wingman status` plus the scan still run.

The scan is:

```sh
sudo WINGMAN_EVIDENCE_DIR=/tmp/wm-evidence python3 -u -m unittest -v \
  tests.test_rc8.SkillImageTests.test_the_image_scans_the_canonical_bad_directory_as_uid_65532
```

A passing scan reports a score of at least 81, severity `CRITICAL`, recommendation `DO_NOT_INSTALL`, engine `2.13.0`, and no LLM. Evidence (os-release, uname, exit codes, status, scan log, scan JSON tarball, serial log) is written under `~/wingman-test/vm/ac7/evidence`.

## Known gaps

The Mint preseed is best effort and was not executed in review. The scan unittest needs Docker in the guest; the cloud images do not install it. The wizard needs Playwright, which this harness does not install.
