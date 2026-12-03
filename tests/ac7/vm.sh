#!/usr/bin/env bash
# Boot disposable AC-7 guests. No host sudo, no pkill, no NAS paths.
# QEMU is the copy under ${QROOT:-$HOME/wingman-test/qroot}, not PATH.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AC7_DIR="${AC7_DIR:-${HOME}/wingman-test/vm/ac7}"
AC7_WHEELS="${AC7_WHEELS:-${AC7_DIR}/wheels}"
QROOT="${QROOT:-${HOME}/wingman-test/qroot}"
QEMU="${QROOT}/usr/bin/qemu-system-x86_64"
QIMG="${QROOT}/usr/bin/qemu-img"
KEY="${HOME}/wingman-test/vm/key"
PUB="${HOME}/wingman-test/vm/key.pub"
SSH_PORT="${AC7_SSH_PORT:-2222}"
TIMEOUT="${AC7_TIMEOUT_SECONDS:-1140}"
# Guest size cap (user-approved 2026-11-12): at most 2 vCPU / 6G.
# 4 vCPU / 8G knocked Omarchy offline. Override downward with AC7_SMP and AC7_MEM_MB
# (use 4096 when someone is using the PC).
AC7_SMP="${AC7_SMP:-2}"
AC7_MEM_MB="${AC7_MEM_MB:-6144}"
RUN="${AC7_DIR}/run"
LOGDIR="${AC7_DIR}/logs"
EVIDENCE_ROOT="${AC7_EVIDENCE:-${AC7_DIR}/evidence}"
FORBIDDEN_DISK="${HOME}/wingman-test/vm/disk.qcow2"
EVIDENCE=""
SERIAL_LOG=""
HTTP_PORT=""
RESULT=0

step() {
  printf '%s %s\n' "$(date -Is)" "$*"
}

qemu_env() {
  env "LD_LIBRARY_PATH=${QROOT}/usr/lib${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}" "$@"
}

check_deadline() {
  if (( SECONDS >= TIMEOUT )); then
    echo "HOLD"
    collect_evidence || true
    stop_recorded || true
    remove_test_overlays || true
    exit 2
  fi
}

stop_one() {
  local pidfile="$1"
  local cmdfile="$2"
  local pid
  local i
  [[ -f "${pidfile}" && -f "${cmdfile}" ]] || return 0
  pid="$(cat "${pidfile}")"
  if [[ ! -d "/proc/${pid}" ]]; then
    rm -f "${pidfile}" "${cmdfile}"
    return 0
  fi
  if ! cmp -s "/proc/${pid}/cmdline" "${cmdfile}"; then
    echo "pid ${pid} cmdline changed; not killing" >&2
    rm -f "${pidfile}" "${cmdfile}"
    return 0
  fi
  kill "${pid}" || true
  i=0
  while [[ -d "/proc/${pid}" ]] && cmp -s "/proc/${pid}/cmdline" "${cmdfile}"; do
    i=$((i + 1))
    if [[ "${i}" -ge 20 ]]; then
      kill -9 "${pid}" || true
      break
    fi
    sleep 0.5
  done
  if [[ -d "/proc/${pid}" ]] && cmp -s "/proc/${pid}/cmdline" "${cmdfile}"; then
    echo "pid ${pid} still running" >&2
    return 1
  fi
  rm -f "${pidfile}" "${cmdfile}"
}

stop_recorded() {
  stop_one "${RUN}/qemu.pid" "${RUN}/qemu.cmdline"
  stop_one "${RUN}/http.pid" "${RUN}/http.cmdline"
}

remove_test_overlays() {
  local path
  [[ -d "${AC7_DIR}/overlays" ]] || return 0
  for path in "${AC7_DIR}/overlays"/*; do
    [[ -e "${path}" ]] || continue
    case "${path}" in
      "${AC7_DIR}/overlays"/*) rm -f -- "${path}" ;;
      *) echo "refusing to delete ${path}" >&2; return 1 ;;
    esac
  done
}

on_exit() {
  stop_recorded || true
}
trap on_exit EXIT

free_port() {
  python3 - <<'PY'
import socket
blocked = {8787, 5173}
for _ in range(50):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    if port not in blocked:
        print(port)
        raise SystemExit(0)
raise SystemExit("no free port")
PY
}

require_host_tools() {
  if [[ "${SSH_PORT}" == "8787" || "${SSH_PORT}" == "5173" ]]; then
    echo "refusing ssh forward on ${SSH_PORT}" >&2
    exit 1
  fi
  if [[ ! -x "${QEMU}" || ! -x "${QIMG}" ]]; then
    echo "qemu is missing under ${QROOT}/usr/bin" >&2
    exit 1
  fi
  if [[ ! -f "${KEY}" || ! -f "${PUB}" ]]; then
    echo "missing ${KEY} or ${PUB}" >&2
    exit 1
  fi
  mkdir -p "${RUN}" "${LOGDIR}" "${AC7_DIR}/bases" "${AC7_DIR}/overlays" "${EVIDENCE_ROOT}"
}

ssh_guest() {
  ssh -i "${KEY}" -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new \
    -o "UserKnownHostsFile=${AC7_DIR}/known_hosts" \
    -o ConnectTimeout=5 -o BatchMode=yes \
    -p "${SSH_PORT}" wing@127.0.0.1 "$@"
}

scp_to() {
  scp -i "${KEY}" -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new \
    -o "UserKnownHostsFile=${AC7_DIR}/known_hosts" \
    -P "${SSH_PORT}" "$1" "wing@127.0.0.1:$2"
}

scp_from() {
  scp -i "${KEY}" -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new \
    -o "UserKnownHostsFile=${AC7_DIR}/known_hosts" \
    -P "${SSH_PORT}" "wing@127.0.0.1:$1" "$2"
}

wait_ssh() {
  rm -f "${AC7_DIR}/known_hosts"
  step "wait for ssh on 127.0.0.1:${SSH_PORT}"
  while true; do
    check_deadline
    if ssh_guest true; then
      step "ssh is up"
      return 0
    fi
    sleep 5
  done
}

wait_cloud_init() {
  step "wait for cloud-init"
  ssh_guest 'sudo cloud-init status --wait >/dev/null || true'
}

wait_qemu_exit() {
  local pid
  step "wait for qemu to exit"
  pid="$(cat "${RUN}/qemu.pid")"
  while [[ -d "/proc/${pid}" ]] && cmp -s "/proc/${pid}/cmdline" "${RUN}/qemu.cmdline"; do
    check_deadline
    sleep 5
  done
  rm -f "${RUN}/qemu.pid" "${RUN}/qemu.cmdline"
  step "qemu has exited"
}

start_http() {
  local dir="$1"
  local pid
  HTTP_PORT="$(free_port)"
  step "seed http 127.0.0.1:${HTTP_PORT}"
  python3 -m http.server "${HTTP_PORT}" --bind 127.0.0.1 --directory "${dir}" >"${LOGDIR}/http.log" 2>&1 &
  pid="$!"
  echo "${pid}" >"${RUN}/http.pid"
  sleep 0.2
  if [[ ! -d "/proc/${pid}" ]]; then
    echo "http server exited" >&2
    cat "${LOGDIR}/http.log" >&2 || true
    exit 1
  fi
  cp "/proc/${pid}/cmdline" "${RUN}/http.cmdline"
}

require_guest_size() {
  local smp="${AC7_SMP}"
  local mem="${AC7_MEM_MB}"
  if ! [[ "${smp}" =~ ^[0-9]+$ && "${mem}" =~ ^[0-9]+$ ]]; then
    echo "AC7_SMP and AC7_MEM_MB must be integers (got smp=${smp} mem=${mem})" >&2
    exit 1
  fi
  if (( smp < 1 || smp > 2 )); then
    echo "refusing guest smp=${smp}: cap is 2 vCPU" >&2
    exit 1
  fi
  if (( mem < 1024 || mem > 6144 )); then
    echo "refusing guest memory ${mem} MB: cap is 6144 MB (6G)" >&2
    exit 1
  fi
}

start_qemu() {
  local name="$1"
  shift
  local pidfile="${RUN}/qemu.pid"
  local pid
  SERIAL_LOG="${LOGDIR}/${name}-serial.log"
  rm -f "${pidfile}" "${RUN}/qemu.cmdline"
  require_guest_size
  step "start qemu ${name} (${AC7_SMP} vCPU / ${AC7_MEM_MB} MB)"
  qemu_env "${QEMU}" \
    -enable-kvm -cpu host -m "${AC7_MEM_MB}" -smp "${AC7_SMP}" \
    -pidfile "${pidfile}" \
    -display none \
    -serial "file:${SERIAL_LOG}" \
    -daemonize \
    -no-reboot \
    "$@"
  pid="$(cat "${pidfile}")"
  if [[ ! -d "/proc/${pid}" ]]; then
    echo "qemu exited immediately" >&2
    exit 1
  fi
  cp "/proc/${pid}/cmdline" "${RUN}/qemu.cmdline"
  step "qemu pid ${pid}"
}

render_cloud_seed() {
  local dest="$1"
  local pub
  mkdir -p "${dest}"
  pub="$(cat "${PUB}")"
  python3 - "${ROOT}/seed/user-data.tmpl" "${dest}/user-data" "${pub}" <<'PY'
import pathlib, sys
src, dest, pub = sys.argv[1:]
text = pathlib.Path(src).read_text()
if "__SSH_PUBKEY__" not in text:
    raise SystemExit("user-data template is missing the pubkey slot")
pathlib.Path(dest).write_text(text.replace("__SSH_PUBKEY__", pub.strip()))
PY
  cp "${ROOT}/seed/meta-data.tmpl" "${dest}/meta-data"
}

password_hash() {
  local secret
  secret="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
  if command -v openssl >/dev/null 2>&1; then
    openssl passwd -6 "${secret}"
  else
    python3 -c 'import crypt,sys; print(crypt.crypt(sys.argv[1], crypt.mksalt(crypt.METHOD_SHA512)))' "${secret}"
  fi
}

render_preseed() {
  local dest="$1"
  local seed_url="$2"
  local pwhash
  local pub
  pwhash="$(password_hash)"
  pub="$(cat "${PUB}")"
  python3 - "${ROOT}/mint/preseed.cfg" "${dest}/preseed.cfg" "${dest}/success.sh" "${pwhash}" "${seed_url}" "${pub}" <<'PY'
import pathlib, sys
preseed_src, preseed_dest, script_dest, pwhash, seed_url, pub = sys.argv[1:]
text = pathlib.Path(preseed_src).read_text()
for slot in ("__PASSWORD_HASH__", "__SEED_URL__"):
    if slot not in text:
        raise SystemExit("preseed missing " + slot)
text = text.replace("__PASSWORD_HASH__", pwhash).replace("__SEED_URL__", seed_url)
pathlib.Path(preseed_dest).write_text(text)
pathlib.Path(script_dest).write_text(
    "#!/bin/sh\n"
    "set -eu\n"
    "export DEBIAN_FRONTEND=noninteractive\n"
    "apt-get update\n"
    "apt-get install -y openssh-server\n"
    "mkdir -p /home/wing/.ssh\n"
    "printf '%s\\n' " + repr(pub.strip()) + " > /home/wing/.ssh/authorized_keys\n"
    "chown -R wing:wing /home/wing/.ssh\n"
    "chmod 700 /home/wing/.ssh\n"
    "chmod 600 /home/wing/.ssh/authorized_keys\n"
    "printf '%s\\n' 'wing ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/wing\n"
    "chmod 440 /etc/sudoers.d/wing\n"
)
PY
}

one_image() {
  local dir="$1"
  local glob="$2"
  local label="$3"
  local matches=()
  local path
  shopt -s nullglob
  for path in "${dir}/"${glob}; do
    matches+=("${path}")
  done
  shopt -u nullglob
  if [[ "${#matches[@]}" -ne 1 ]]; then
    echo "need exactly one ${label} image (found ${#matches[@]})" >&2
    exit 1
  fi
  printf '%s\n' "${matches[0]}"
}

refuse_shared_disk() {
  local disk="$1"
  local backing
  local forbidden
  local resolved
  forbidden="$(readlink -f "${FORBIDDEN_DISK}" 2>/dev/null || printf '%s' "${FORBIDDEN_DISK}")"
  resolved="$(readlink -f "${disk}")"
  if [[ "${resolved}" == "${forbidden}" ]]; then
    echo "refusing ${FORBIDDEN_DISK}" >&2
    exit 1
  fi
  backing="$(qemu_env "${QIMG}" info --output=json "${disk}" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("backing-filename") or "")')"
  if [[ -n "${backing}" ]]; then
    backing="$(readlink -f "${backing}" 2>/dev/null || printf '%s' "${backing}")"
    if [[ "${backing}" == "${forbidden}" ]]; then
      echo "refusing an overlay of ${FORBIDDEN_DISK}" >&2
      exit 1
    fi
  fi
}

boot_cloud() {
  local name="$1"
  local disk="$2"
  local seed="$3"
  refuse_shared_disk "${disk}"
  render_cloud_seed "${seed}"
  start_http "${seed}"
  start_qemu "${name}" \
    -drive "file=${disk},format=qcow2,if=virtio" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22" \
    -device virtio-net-pci,netdev=net0 \
    -smbios "type=1,serial=ds=nocloud;s=http://10.0.2.2:${HTTP_PORT}/"
}

note_rc() {
  local name="$1"
  local rc="$2"
  printf '%s\n' "${rc}" >"${EVIDENCE}/${name}.exit"
  if [[ "${rc}" -ne 0 ]]; then
    RESULT=1
  fi
}

guest_step() {
  local name="$1"
  shift
  local start
  local end
  local rc
  start="$(date -Is)"
  step "${name}"
  printf '%s start %s\n' "${start}" "${name}" >>"${EVIDENCE}/setup-steps.txt"
  rc="$(run_remote "${EVIDENCE}/${name}.txt" "$@")"
  end="$(date -Is)"
  printf '%s end %s rc=%s\n' "${end}" "${name}" "${rc}" >>"${EVIDENCE}/setup-steps.txt"
  note_rc "${name}" "${rc}"
}

collect_evidence() {
  [[ -n "${EVIDENCE}" && -d "${EVIDENCE}" ]] || return 0
  if [[ -n "${SERIAL_LOG}" && -f "${SERIAL_LOG}" ]]; then
    cp "${SERIAL_LOG}" "${EVIDENCE}/serial.log" || true
  fi
  if ssh_guest true; then
    ssh_guest 'cat /etc/os-release' >"${EVIDENCE}/os-release" || true
    ssh_guest 'uname -a' >"${EVIDENCE}/uname.txt" || true
    ssh_guest 'sudo tar -C /tmp/wm-evidence -cf - .' >"${EVIDENCE}/scan-evidence.tar" || true
  fi
  step "evidence ${EVIDENCE}"
}

run_remote() {
  local log="$1"
  shift
  local rc
  set +e
  ssh_guest "$@" >"${log}" 2>&1
  rc=$?
  set -e
  printf '%s' "${rc}"
}

cmd_base_debian() {
  local image
  local base="${AC7_DIR}/bases/debian13.qcow2"
  local seed="${RUN}/seed-debian"
  image="$(one_image "${AC7_DIR}/debian" 'debian-13-generic-amd64-*.qcow2' "debian13")"
  if [[ -f "${base}" && -f "${base}.ready" ]]; then
    step "debian13 base already ready"
    return 0
  fi
  rm -f "${base}" "${base}.ready"
  step "create debian13 base overlay"
  qemu_env "${QIMG}" create -f qcow2 -F qcow2 -b "${image}" "${base}" 40G
  boot_cloud "debian13-base" "${base}" "${seed}"
  wait_ssh
  wait_cloud_init
  step "apt-get update"
  ssh_guest 'sudo apt-get update'
  ssh_guest 'sudo poweroff' || true
  wait_qemu_exit
  stop_one "${RUN}/http.pid" "${RUN}/http.cmdline"
  date -Is >"${base}.ready"
  step "debian13 base ready"
}

cmd_base_mint() {
  local iso="${AC7_DIR}/mint/linuxmint-22.3-xfce-64bit.iso"
  local kernel="${AC7_DIR}/mint/casper/vmlinuz"
  local initrd="${AC7_DIR}/mint/casper/initrd.lz"
  local base="${AC7_DIR}/bases/mint223.qcow2"
  local seed="${RUN}/seed-mint"
  if [[ ! -f "${iso}" || ! -s "${kernel}" || ! -s "${initrd}" ]]; then
    echo "mint image or casper kernel is missing; run fetch_images.sh" >&2
    exit 1
  fi
  if [[ -f "${base}" && -f "${base}.ready" ]]; then
    step "mint223 base already ready"
    return 0
  fi
  rm -f "${base}" "${base}.ready"
  step "create mint223 disk"
  qemu_env "${QIMG}" create -f qcow2 "${base}" 40G
  mkdir -p "${seed}"
  start_http "${seed}"
  render_preseed "${seed}" "http://10.0.2.2:${HTTP_PORT}"
  start_qemu "mint223-install" \
    -drive "file=${base},format=qcow2,if=virtio" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22" \
    -device virtio-net-pci,netdev=net0 \
    -kernel "${kernel}" -initrd "${initrd}" -cdrom "${iso}" \
    -append "boot=casper automatic-ubiquity noprompt console=ttyS0 debian-installer/framebuffer=false ubiquity/frontend=noninteractive url=http://10.0.2.2:${HTTP_PORT}/preseed.cfg"
  wait_qemu_exit
  stop_one "${RUN}/http.pid" "${RUN}/http.cmdline"
  step "boot installed mint223"
  start_qemu "mint223-base" \
    -drive "file=${base},format=qcow2,if=virtio" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22" \
    -device virtio-net-pci,netdev=net0
  wait_ssh
  ssh_guest 'sudo poweroff' || true
  wait_qemu_exit
  date -Is >"${base}.ready"
  step "mint223 base ready"
}

# GitHub source archives have one top-level directory. A flat archive does not.
stage_ac7_src() {
  local dest="$1"
  local archive="$2"
  local entries=()
  local entry
  local only
  rm -rf "${dest}"
  mkdir -p "${dest}"
  tar -xf "${archive}" -C "${dest}"
  if [[ ! -f "${dest}/tests/test_rc8.py" ]]; then
    shopt -s nullglob dotglob
    for entry in "${dest}"/*; do
      entries+=("${entry}")
    done
    shopt -u nullglob dotglob
    if [[ "${#entries[@]}" -eq 1 && -d "${entries[0]}" ]]; then
      only="${entries[0]}"
      mv "${only}" "${dest}.lift"
      rmdir "${dest}"
      mv "${dest}.lift" "${dest}"
    fi
  fi
  if [[ ! -f "${dest}/tests/test_rc8.py" ]]; then
    echo "missing tests/test_rc8.py in ${dest} after extracting ${archive}" >&2
    echo "top level:" >&2
    shopt -s nullglob dotglob
    for entry in "${dest}"/*; do
      basename "${entry}" >&2
    done
    shopt -u nullglob dotglob
    exit 1
  fi
}

# Compare one directory to the lock. Extra files are ignored. Nothing is downloaded.
verify_wheel_dir() {
  local lock="$1"
  local wheel_dir="$2"
  local label="$3"
  local names_out="${4:-}"
  python3 - "${lock}" "${wheel_dir}" "${label}" "${names_out}" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

lock_path, wheel_dir, label, names_out = sys.argv[1:]
try:
    lock = json.loads(Path(lock_path).read_text())
except (OSError, json.JSONDecodeError) as exc:
    raise SystemExit(f"{label}: cannot read lock {lock_path}: {exc}")
wheels = lock.get("wheels") if isinstance(lock, dict) else None
if not isinstance(wheels, list) or not wheels:
    raise SystemExit(f"{label}: {lock_path} has no wheels")
problems = []
names = []
for item in wheels:
    if not isinstance(item, dict):
        problems.append("lock entry is not an object")
        continue
    filename = str(item.get("filename") or "")
    digest = str(item.get("sha256") or "").lower()
    if (
        not filename
        or "/" in filename
        or filename.startswith(".")
        or ".." in filename
        or len(digest) != 64
    ):
        problems.append(f"lock entry incomplete: {filename or item!r}")
        continue
    path = Path(wheel_dir) / filename
    if not path.is_file():
        problems.append(f"missing {filename}")
        continue
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual != digest:
        problems.append(f"hash mismatch {filename}")
        continue
    names.append(filename)
if problems:
    print(f"{label}: locked wheels failed ({len(problems)})", file=sys.stderr)
    for line in problems:
        print(line, file=sys.stderr)
    raise SystemExit(1)
if names_out:
    Path(names_out).write_text("".join(f"{name}\n" for name in names))
print(f"{label}: {len(names)} locked wheels match")
PY
}

stage_guest_wheels() {
  local lock_local="${RUN}/skillspector.lock.json"
  local names="${RUN}/wheel-names.txt"
  local bundle="${RUN}/locked-wheels.tgz"
  step "check host wheels in ${AC7_WHEELS}"
  mkdir -p "${RUN}"
  if ! scp_from "/home/wing/ac7-src/supply/skillspector.lock.json" "${lock_local}"; then
    echo "extracted source has no supply/skillspector.lock.json" >&2
    exit 1
  fi
  if [[ ! -d "${AC7_WHEELS}" ]]; then
    echo "host wheel dir is missing: ${AC7_WHEELS}" >&2
    exit 1
  fi
  verify_wheel_dir "${lock_local}" "${AC7_WHEELS}" "host" "${names}"
  step "copy locked wheels into the guest"
  tar -C "${AC7_WHEELS}" -czf "${bundle}" --files-from="${names}"
  scp_to "${bundle}" "/home/wing/locked-wheels.tgz"
  ssh_guest 'rm -rf ~/ac7-src/supply/wheels && mkdir -p ~/ac7-src/supply/wheels && tar -xzf ~/locked-wheels.tgz -C ~/ac7-src/supply/wheels'
  ssh_guest bash -s <<EOF
set -euo pipefail
$(declare -f verify_wheel_dir)
verify_wheel_dir "\$HOME/ac7-src/supply/skillspector.lock.json" "\$HOME/ac7-src/supply/wheels" "guest" ""
EOF
}

cmd_test() {
  local mode="$1"
  shift
  if [[ "${mode}" != "full" && "${mode}" != "scan" ]]; then
    usage
  fi
  local distro="$1"
  local deb="$2"
  local expect="$3"
  local tarball="$4"
  local actual
  local base
  local overlay
  local seed="${RUN}/seed-test"
  local deb_base
  local rc
  actual="$(sha256sum "${deb}" | awk 'NR==1 { print $1 }')"
  if [[ "${actual}" != "${expect}" ]]; then
    echo "deb sha256 mismatch" >&2
    exit 1
  fi
  deb_base="$(basename "${deb}")"
  case "${deb_base}" in
    wingman_*.deb) ;;
    *) echo "package name must match wingman_*.deb" >&2; exit 1 ;;
  esac
  if [[ ! -f "${tarball}" ]]; then
    echo "missing source tarball ${tarball}" >&2
    exit 1
  fi
  EVIDENCE="${EVIDENCE_ROOT}/${distro}-$(date -u +%Y%m%dT%H%M%SZ)"
  mkdir -p "${EVIDENCE}"
  step "evidence dir ${EVIDENCE}"
  case "${distro}" in
    ubuntu2404)
      base="$(one_image "${AC7_DIR}/ubuntu" 'ubuntu-24.04-server-cloudimg-amd64.img' "ubuntu2404")"
      ;;
    debian13)
      base="${AC7_DIR}/bases/debian13.qcow2"
      [[ -f "${base}.ready" ]] || { echo "debian13 base is not ready" >&2; exit 1; }
      ;;
    mint223)
      base="${AC7_DIR}/bases/mint223.qcow2"
      [[ -f "${base}.ready" ]] || { echo "mint223 base is not ready" >&2; exit 1; }
      ;;
    *)
      echo "unknown distro ${distro}" >&2
      exit 2
      ;;
  esac
  overlay="${AC7_DIR}/overlays/${distro}-test.qcow2"
  rm -f "${overlay}"
  qemu_env "${QIMG}" create -f qcow2 -F qcow2 -b "${base}" "${overlay}" 40G
  refuse_shared_disk "${overlay}"
  if [[ "${distro}" == "mint223" ]]; then
    start_qemu "${distro}-test" \
      -drive "file=${overlay},format=qcow2,if=virtio" \
      -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22" \
      -device virtio-net-pci,netdev=net0
  else
    boot_cloud "${distro}-test" "${overlay}" "${seed}"
  fi
  wait_ssh
  step "copy package and source"
  scp_to "${deb}" "/home/wing/${deb_base}"
  scp_to "${tarball}" "/home/wing/ac7-src.tar.gz"
  ssh_guest bash -s <<EOF
set -euo pipefail
$(declare -f stage_ac7_src)
stage_ac7_src "\$HOME/ac7-src" "\$HOME/ac7-src.tar.gz"
EOF
  cat >"${EVIDENCE}/summary.txt" <<'EOF'
AC-7 results are e2e-mode installs, not a default guided install.
setup.env is mode 0600 and matches tests/e2e_deb.sh:
WINGMAN_E2E=1
WINGMAN_SKIP_FIREWALL=1
WINGMAN_SKIP_GPU=1
WINGMAN_FORBID_WHEEL_FETCH=1
EOF
  step "setup.env from tests/e2e_deb.sh"
  ssh_guest 'sudo install -d -m 0750 /etc/wingman && sudo install -m 0600 /dev/stdin /etc/wingman/setup.env' <<'EOF'
WINGMAN_E2E=1
WINGMAN_SKIP_FIREWALL=1
WINGMAN_SKIP_GPU=1
WINGMAN_FORBID_WHEEL_FETCH=1
EOF
  wait_cloud_init
  guest_step install "cd ~ && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y python3-venv python3-pip ./${deb_base}"
  if [[ "${mode}" == "full" ]]; then
    guest_step venv "sudo python3 -m venv /opt/wingman-e2e-venv"
    guest_step pip-upgrade "sudo /opt/wingman-e2e-venv/bin/pip install --upgrade pip"
    guest_step pip-playwright "sudo /opt/wingman-e2e-venv/bin/pip install playwright"
    guest_step playwright-chromium "sudo /opt/wingman-e2e-venv/bin/playwright install --with-deps chromium"
    guest_step wizard "cd ~/ac7-src && sudo /opt/wingman-e2e-venv/bin/python tests/e2e_wizard.py"
  else
    step "scan-only: skip venv, Playwright, and wizard"
  fi
  stage_guest_wheels
  step "wingman status"
  rc="$(run_remote "${EVIDENCE}/status.txt" "sudo wingman status")"
  note_rc status "${rc}"
  step "canonical scan"
  rc="$(run_remote "${EVIDENCE}/scan.txt" "cd ~/ac7-src && sudo WINGMAN_EVIDENCE_DIR=/tmp/wm-evidence python3 -u -m unittest -v tests.test_rc8.SkillImageTests.test_the_image_scans_the_canonical_bad_directory_as_uid_65532")"
  note_rc scan "${rc}"
  collect_evidence
  ssh_guest 'sudo poweroff' || true
  wait_qemu_exit
  stop_one "${RUN}/http.pid" "${RUN}/http.cmdline" || true
  remove_test_overlays
  step "test ${distro} result ${RESULT}"
  exit "${RESULT}"
}

cmd_cleanup() {
  step "cleanup"
  stop_recorded
  remove_test_overlays
  step "cleanup done"
}

usage() {
  echo "usage: vm.sh base debian13|mint223" >&2
  echo "       vm.sh test ubuntu2404|debian13|mint223 DEB SHA256 TARBALL" >&2
  echo "       vm.sh scan ubuntu2404|debian13|mint223 DEB SHA256 TARBALL" >&2
  echo "       vm.sh cleanup" >&2
  exit 2
}

main() {
  local cmd="${1:-}"
  [[ -n "${cmd}" ]] || usage
  shift
  case "${cmd}" in
    base)
      require_guest_size
      require_host_tools
      case "${1:-}" in
        debian13) cmd_base_debian ;;
        mint223) cmd_base_mint ;;
        *) usage ;;
      esac
      ;;
    test)
      require_guest_size
      require_host_tools
      [[ $# -eq 4 ]] || usage
      cmd_test full "$@"
      ;;
    scan)
      require_guest_size
      require_host_tools
      [[ $# -eq 4 ]] || usage
      cmd_test scan "$@"
      ;;
    cleanup)
      mkdir -p "${RUN}" "${AC7_DIR}/overlays"
      cmd_cleanup
      ;;
    *)
      usage
      ;;
  esac
}

main "$@"
