#!/usr/bin/env bash
# viny-motion-emu.sh - Custom Android emulator driver (Genymotion-independent).
# Drives the two provisioned AVDs from setup-custom-emulator.sh:
#   root profile: viny-motion       (google_apis, userdebug -> auto adb root)
#   play profile: viny-motion-play  (google_apis_playstore -> user build; Magisk optional)
# Default commands operate on the root profile (serial emulator-5554).
#
# Usage:
#   viny-motion-emu.sh start [root|play|all]   # boot + auto-root root profile
#   viny-motion-emu.sh stop [root|play|all]    # shutdown profile(s)
#   viny-motion-emu.sh status [root|play|all]  # device + boot + root state
#   viny-motion-emu.sh profiles                # list AVDs/profiles + running/root state
#   viny-motion-emu.sh root [root|play]        # adb root on the selected profile
#   viny-motion-emu.sh adb <args...>           # run adb against the root profile
#   viny-motion-emu.sh screenshot <path>       # capture screen to PNG
#   viny-motion-emu.sh snap save|load <name>   # snapshot save/restore
#   viny-motion-emu.sh install <apk>           # install an APK
#   viny-motion-emu.sh proxy <h:p>             # set global HTTP proxy (e.g. Burp)
#   viny-motion-emu.sh unproxy                 # clear global HTTP proxy
#   viny-motion-emu.sh info                    # device model / android version / root
#   viny-motion-emu.sh fix-keyboard [--reset]  # fix "keyboard not opening"
#
# Env overrides: VINY_AVD / VINY_SERIAL (root profile), VINY_PLAY_AVD /
# VINY_PLAY_SERIAL (play profile), VINY_RAMDISK, VINY_PLAY_RAMDISK, VINY_BOOT_TIMEOUT.
set -uo pipefail

ANDROID_HOME="${ANDROID_HOME:-$HOME/android-sdk}"
EMU="$ANDROID_HOME/emulator/emulator"
ADB="$ANDROID_HOME/platform-tools/adb"
ROOT_AVD="${VINY_AVD:-viny-motion}"
ROOT_SERIAL="${VINY_SERIAL:-emulator-5554}"
PLAY_AVD="${VINY_PLAY_AVD:-viny-motion-play}"
PLAY_SERIAL="${VINY_PLAY_SERIAL:-emulator-5556}"
BOOT_TIMEOUT="${VINY_BOOT_TIMEOUT:-180}"
SERIAL="$ROOT_SERIAL"

if [ -z "${ANDROID_AVD_HOME:-}" ]; then
  if [ -f "$HOME/.config/.android/avd/${ROOT_AVD}.ini" ]; then
    export ANDROID_AVD_HOME="$HOME/.config/.android/avd"
  elif [ -f "$HOME/.android/avd/${ROOT_AVD}.ini" ]; then
    export ANDROID_AVD_HOME="$HOME/.android/avd"
  fi
fi

[ -x "$EMU" ] || { echo "ERROR: emulator not found at $EMU"; exit 1; }
[ -x "$ADB" ] || { echo "ERROR: adb not found at $ADB"; exit 1; }

a_ser() { local s="$1"; shift; "$ADB" -s "$s" "$@"; }
a() { a_ser "$SERIAL" "$@"; }

P_AVD="$ROOT_AVD"; P_SERIAL="$ROOT_SERIAL"; P_KIND="google_apis (userdebug, adb-rootable)"; P_ROOTABLE=1; P_PROFILE="root"
profile_vars() {
  case "${1:-root}" in
    root|default|viny-motion) P_PROFILE="root"; P_AVD="$ROOT_AVD"; P_SERIAL="$ROOT_SERIAL"; P_KIND="google_apis (userdebug, adb-rootable)"; P_ROOTABLE=1 ;;
    play|playstore|viny-motion-play|google_apis_playstore) P_PROFILE="play"; P_AVD="$PLAY_AVD"; P_SERIAL="$PLAY_SERIAL"; P_KIND="google_apis_playstore (user build, Magisk required for root)"; P_ROOTABLE=0 ;;
    *) echo "[viny-motion] ERROR: unknown emulator profile '${1}'. Use: root|play|all" >&2; return 1 ;;
  esac
}

wait_boot() {
  local serial="$1" i b
  echo "[viny-motion] waiting for $serial boot (up to ${BOOT_TIMEOUT}s)..."
  for i in $(seq 1 $((BOOT_TIMEOUT / 5))); do
    b=$(a_ser "$serial" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')
    [ "$b" = "1" ] && { echo "[viny-motion] $serial BOOTED after ~$((i * 5))s"; return 0; }
    sleep 5
  done
  echo "[viny-motion] ERROR: $serial boot timeout"
  return 1
}

keyboard_setting() {
  local serial="$1"
  a_ser "$serial" shell settings put secure show_ime_with_hard_keyboard 1 >/dev/null 2>&1
  a_ser "$serial" shell ime enable com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME >/dev/null 2>&1
  a_ser "$serial" shell ime set   com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME >/dev/null 2>&1
}

is_rooted() {
  local serial="$1"
  [ "$(a_ser "$serial" shell id -u 2>/dev/null | tr -d '\r' | head -1)" = "0" ] && return 0
  [ "$(a_ser "$serial" shell 'su -c id -u' 2>/dev/null | tr -d '\r' | tail -1)" = "0" ] && return 0
  return 1
}

root_one() {
  local serial="$1" uid="" _
  for _ in 1 2 3; do
    a_ser "$serial" root >/dev/null 2>&1 || true
    sleep 3
    a_ser "$serial" wait-for-device >/dev/null 2>&1 || true
    uid="$(a_ser "$serial" shell id -u 2>/dev/null | tr -d '\r' | head -1)"
    [ "$uid" = "0" ] && { echo "[viny-motion] $serial rooted (uid=0)"; return 0; }
    sleep 2
  done
  if [ "$(a_ser "$serial" shell 'su -c id -u' 2>/dev/null | tr -d '\r' | tail -1)" = "0" ]; then
    echo "[viny-motion] $serial rooted via su (uid=0)"
    return 0
  fi
  echo "[viny-motion] WARN: $serial not rooted (uid=${uid:-unknown}) — Play Store user builds refuse adb root; root profile uses google_apis userdebug"
  return 1
}

start_one() {
  local profile="$1" args=() ramdisk="" i cand
  profile_vars "$profile" || return 1
  local p_avd="$P_AVD" p_serial="$P_SERIAL" p_rootable="$P_ROOTABLE"
  if a_ser "$p_serial" get-state >/dev/null 2>&1; then
    echo "[viny-motion] $profile already running ($p_serial, avd $p_avd)"
    [ "$p_rootable" = "1" ] && root_one "$p_serial" || true
    return 0
  fi
  if ! "$EMU" -list-avds 2>/dev/null | grep -qx "$p_avd"; then
    echo "[viny-motion] ERROR: AVD '$p_avd' not found (profile $profile). Create both AVDs with ./extras/setup-custom-emulator.sh"
    return 1
  fi
  args=(-avd "$p_avd" -no-window -no-audio -no-boot-anim -gpu swiftshader_indirect -no-snapshot -camera-back none -camera-front none)
  if [[ "$p_serial" =~ ^emulator-([0-9]+)$ ]]; then
    args+=(-port "${BASH_REMATCH[1]}")
  fi
  if [ "$profile" = "root" ] && [ -n "${VINY_RAMDISK:-}" ] && [ -f "${VINY_RAMDISK}" ]; then
    ramdisk="$VINY_RAMDISK"
  fi
  if [ "$profile" = "play" ]; then
    for cand in "${VINY_PLAY_RAMDISK:-}" "$HOME/android-sdk/ramdisk-magisk.img" "$(dirname "$0")/ramdisk-magisk.img"; do
      [ -n "$cand" ] && [ -f "$cand" ] && { ramdisk="$cand"; break; }
    done
  fi
  if [ -n "$ramdisk" ]; then
    args+=(-ramdisk "$ramdisk")
    echo "[viny-motion] $profile using ramdisk: $ramdisk"
  fi
  nohup "$EMU" "${args[@]}" > "/tmp/viny-motion-emu-${p_serial}.log" 2>&1 &
  echo "[viny-motion] $profile emulator launching: avd=$p_avd serial=$p_serial (pid $!)"
  for i in $(seq 1 24); do
    a_ser "$p_serial" get-state >/dev/null 2>&1 && break
    sleep 5
  done
  wait_boot "$p_serial" || return 1
  keyboard_setting "$p_serial" || true
  if [ "$p_rootable" = "1" ]; then
    root_one "$p_serial" || true
  elif is_rooted "$p_serial"; then
    echo "[viny-motion] $profile rooted via Magisk/su (uid=0)"
  else
    echo "[viny-motion] $profile running as user build (not rooted; optional Magisk ramdisk: VINY_PLAY_RAMDISK=/path/ramdisk-magisk.img)"
  fi
  return 0
}

stop_one() {
  local profile="$1"
  profile_vars "$profile" || return 1
  local p_avd="$P_AVD" p_serial="$P_SERIAL"
  a_ser "$p_serial" emu kill >/dev/null 2>&1 || pkill -f "$EMU.*$p_avd" 2>/dev/null || true
  echo "[viny-motion] stop requested: $profile ($p_avd / $p_serial)"
}

print_status_one() {
  local profile="$1"
  profile_vars "$profile" || return 1
  local p_avd="$P_AVD" p_serial="$P_SERIAL"
  if a_ser "$p_serial" get-state >/dev/null 2>&1; then
    local state model boot uid root_state
    state="$(a_ser "$p_serial" get-state 2>/dev/null | tr -d '\r')"
    model="$(a_ser "$p_serial" shell getprop ro.product.model 2>/dev/null | tr -d '\r')"
    boot="$(a_ser "$p_serial" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')"
    uid="$(a_ser "$p_serial" shell id -u 2>/dev/null | tr -d '\r' | head -1)"
    if is_rooted "$p_serial"; then root_state="rooted"; else root_state="not-rooted (uid=${uid:-unknown})"; fi
    echo "[viny-motion] $profile: $p_serial avd=$p_avd state=$state model=${model:-?} boot=${boot:-?} $root_state"
  else
    echo "[viny-motion] $profile: $p_serial avd=$p_avd NOT RUNNING"
    return 1
  fi
}

print_profiles() {
  local avds
  avds="$("$EMU" -list-avds 2>/dev/null | tr '\n' ' ')"
  echo "[viny-motion] available AVDs: ${avds:-none}"
  local prof
  for prof in root play; do
    profile_vars "$prof" || continue
    local avd_state="missing" run_state="stopped" root_state="no" rootable="yes"
    printf '%s\n' "$avds" | tr ' ' '\n' | grep -qx "$P_AVD" && avd_state="present"
    a_ser "$P_SERIAL" get-state >/dev/null 2>&1 && run_state="running"
    [ "$run_state" = "running" ] && is_rooted "$P_SERIAL" && root_state="yes"
    [ "$P_ROOTABLE" = "1" ] || rootable="magisk-only"
    echo "[viny-motion] profile=$prof avd=$P_AVD ($avd_state) serial=$P_SERIAL ($run_state) rootable=$rootable rooted=$root_state image=\"$P_KIND\""
  done
}

cmd="${1:-status}"
shift || true
case "$cmd" in
  start)
    target="${1:-root}"
    case "$target" in
      all) start_one root; rc1=$?; start_one play; rc2=$?; [ $rc1 -eq 0 ] && [ $rc2 -eq 0 ] ;;
      *) start_one "$target" ;;
    esac
    ;;
  stop)
    target="${1:-root}"
    case "$target" in
      all) stop_one root; stop_one play ;;
      *) stop_one "$target" ;;
    esac
    ;;
  status)
    target="${1:-root}"
    case "$target" in
      all) print_status_one root; print_status_one play ;;
      *) print_status_one "$target" ;;
    esac
    ;;
  profiles|list)
    print_profiles
    ;;
  root)
    target="${1:-root}"
    case "$target" in
      all)
        rc=0
        profile_vars root && { root_one "$ROOT_SERIAL" || rc=1; }
        profile_vars play && { root_one "$PLAY_SERIAL" || rc=1; }
        exit $rc
        ;;
      *)
        profile_vars "$target" || exit 1
        if [ "$P_ROOTABLE" = "1" ]; then
          root_one "$P_SERIAL"; exit $?
        fi
        if is_rooted "$P_SERIAL"; then
          echo "[viny-motion] $P_SERIAL already rooted via Magisk/su (uid=0)"
          exit 0
        fi
        root_one "$P_SERIAL"
        rc=$?
        [ $rc -ne 0 ] && echo "[viny-motion] hint: Play Store AVD is a production image. Boot with a Magisk-patched ramdisk (VINY_PLAY_RAMDISK=/path/ramdisk-magisk.img) or use the 'root' profile (viny-motion, google_apis userdebug)."
        exit $rc
        ;;
    esac
    ;;
  adb)
    a "$@"
    ;;
  screenshot)
    [ -n "${1:-}" ] || { echo "usage: viny-motion-emu.sh screenshot <path>"; exit 1; }
    a exec-out screencap -p > "$1"
    echo "[viny-motion] screenshot saved: $1 ($(stat -c%s "$1" 2>/dev/null) bytes)"
    ;;
  snap)
    case "${1:-}" in
      save) a emu avd snapshot save "${2:?name required}"; echo "[viny-motion] snapshot saved: $2" ;;
      load) a emu avd snapshot load "${2:?name required}"; echo "[viny-motion] snapshot loaded: $2" ;;
      *) echo "usage: viny-motion-emu.sh snap save|load <name>"; exit 1 ;;
    esac
    ;;
  install)
    [ -n "${1:-}" ] || { echo "usage: viny-motion-emu.sh install <apk>"; exit 1; }
    a install -r "$1"
    ;;
  proxy)
    [ -n "${1:-}" ] || { echo "usage: viny-motion-emu.sh proxy <host:port>"; exit 1; }
    a shell settings put global http_proxy "$1"
    echo "[viny-motion] proxy set: $1"
    ;;
  unproxy)
    a shell settings put global http_proxy :0
    echo "[viny-motion] proxy cleared"
    ;;
  fix-keyboard)
    keyboard_setting "$SERIAL"
    if [ "${1:-}" = "--reset" ]; then
      a shell pm clear com.google.android.inputmethod.latin >/dev/null 2>&1 || true
      sleep 1
      keyboard_setting "$SERIAL"
      echo "[viny-motion] keyboard fully reset (Gboard state cleared)"
    else
      echo "[viny-motion] keyboard fix applied (show_ime_with_hard_keyboard=1, IME reselected)"
      echo "[viny-motion] still only a floating toolbar? run: $0 fix-keyboard --reset"
    fi
    ;;
  info)
    echo "profile:    root ($ROOT_AVD / $ROOT_SERIAL)"
    echo "model:      $(a shell getprop ro.product.model 2>/dev/null | tr -d '\r')"
    echo "android:    $(a shell getprop ro.build.version.release 2>/dev/null | tr -d '\r') (SDK $(a shell getprop ro.build.version.sdk 2>/dev/null | tr -d '\r'))"
    echo "abi:        $(a shell getprop ro.product.cpu.abi 2>/dev/null | tr -d '\r')"
    echo "root:       $(a shell id 2>/dev/null | head -c 80 | tr -d '\r')"
    ;;
  *)
    echo "usage: viny-motion-emu.sh start|stop|status|profiles|root|adb|screenshot|snap|install|proxy|unproxy|fix-keyboard|info [root|play|all]"
    exit 1
    ;;
esac
