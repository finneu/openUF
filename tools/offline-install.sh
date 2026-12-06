#!/bin/sh
# openUF offline installer -- ships as install-offline.sh in the root of a bundle
# that tools/offline-bundle.sh built. Runs setup.sh with no internet at all:
#
#   cd /tmp && tar -xzf openuf-offline-<release>-<target>.tar.gz
#   sh /tmp/openuf-offline-<release>-<target>/install-offline.sh [setup.sh options]
#
# Every setup.sh option works (--yes, --controller, --modelmap ...); the
# defaults are setup.sh's own. What this wrapper adds:
#
# - setup.sh's three downloads are pointed at the bundle: OPENUF_SRC (this tree),
#   OPENUF_PKG_DIR (the openuf/luci-app-openuf packages, when the bundle has
#   them) and RRB_UNIFI_DIR (the pinned roaming plugin).
# - The package manager's feeds are pointed at the bundle's partial mirror for
#   the length of the run and put back afterwards, so every package setup.sh,
#   install.sh, openuf-deps.sh and rrb-unifi-setup ask for resolves locally.
#   The mirror's indexes are upstream's own signed files: opkg/apk verify them
#   against the device's keys exactly as they would online.
# - The reboot. setup.sh reboots as its last step, and a reboot from inside it
#   would leave the device's feeds pointing at a /tmp directory that is gone
#   after the boot. setup.sh therefore always runs with --no-reboot, the feeds
#   are restored, and this script reboots (the same default: yes).
#
# A bundle is built for ONE OpenWrt release and target. Its kmods only load on
# the kernel they were built for and its libraries carry that release's ABI
# names, so a mismatch is refused rather than attempted.

set -u

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd) || exit 1

say()  { printf '%s\n' "$*"; }
die()  { printf '\nerror %s\n' "$*" >&2; exit 1; }

bundle_val() { sed -n "s/^$1=//p" "$HERE/BUNDLE" 2>/dev/null | head -1; }

[ -f "$HERE/BUNDLE" ] || die "$HERE/BUNDLE is missing -- run this from an unpacked openUF offline bundle."
B_RELEASE=$(bundle_val release)
B_TARGET=$(bundle_val target)
B_FORMAT=$(bundle_val format)
B_HEADLESS_ONLY=$(bundle_val headless_only)
B_FEEDS=$(bundle_val feeds)

[ "$(id -u 2>/dev/null || echo 0)" = 0 ] || die "must run as root."
[ -f /etc/openwrt_release ] || die "this does not look like OpenWrt (no /etc/openwrt_release)."

OWRT_VER=$(sed -n "s/^DISTRIB_RELEASE='\(.*\)'/\1/p" /etc/openwrt_release | head -1)
OWRT_TARGET=$(sed -n "s/^DISTRIB_TARGET='\(.*\)'/\1/p" /etc/openwrt_release | head -1)
if [ "$OWRT_VER" != "$B_RELEASE" ] || [ "$OWRT_TARGET" != "$B_TARGET" ]; then
	die "this bundle is for OpenWrt $B_RELEASE $B_TARGET, but this device runs
       ${OWRT_VER:-unknown} ${OWRT_TARGET:-unknown}. Its packages would not load here
       (kernel modules are built for one kernel). Build the matching bundle on a
       machine with internet access:
         sh tools/offline-bundle.sh --release $OWRT_VER --target $OWRT_TARGET"
fi

if command -v apk >/dev/null 2>&1; then PKG=apk
elif command -v opkg >/dev/null 2>&1; then PKG=opkg
else die "neither apk nor opkg found."
fi
[ "$PKG" = "$B_FORMAT" ] || die "the bundle holds $B_FORMAT packages, but this device uses $PKG."

# setup.sh's wpad swap removes the basic build first, adds a full one, and puts
# the basic one back if no full build installs. Online that put-back cannot
# fail; offline it needs the basic build's file in the bundle, or a failed swap
# leaves the radios with no hostapd at all. Checked before anything changes.
case "$PKG" in
	apk)  installed() { apk list -I "$1" 2>/dev/null | grep -q "^$1-[0-9]"; } ;;
	opkg) installed() { opkg list-installed "$1" 2>/dev/null | grep -q "^$1 "; } ;;
esac
in_bundle() { grep -q "\"$1\":" "$HERE/mirror/MIRROR.json"; }
for p in wpad-basic-mbedtls wpad-basic-wolfssl wpad-basic-openssl wpad-basic wpad-mini \
		hostapd-basic-mbedtls hostapd-basic-wolfssl hostapd-basic-openssl hostapd-basic; do
	installed "$p" || continue
	in_bundle "$p" || die "this device runs $p, which this bundle does not carry. setup.sh
       replaces it with a full build and needs it to fall back on. Rebuild the
       bundle without --wpad-crypto (which keeps every variant)."
	_full=$(echo "$p" | sed 's/-basic//; s/^wpad-mini$/wpad/')
	in_bundle "$_full" || die "this device runs $p, and its full build $_full is not in this
       bundle. Rebuild the bundle without --wpad-crypto (which keeps every variant)."
	break
done

# ── Arguments: everything goes to setup.sh except the reboot ────────────────
REBOOT=""
ASSUME_YES=0
WANT_WEB=0
ARGS_FILE=$HERE/.setup-args
: > "$ARGS_FILE" || die "cannot write in $HERE"
# The arguments are kept one per line in a file and replayed with `set --`
# below, because a POSIX shell has no arrays and a value may contain spaces.
for a in "$@"; do
	case "$a" in
		--reboot)        REBOOT=1; continue ;;
		--no-reboot)     REBOOT=0; continue ;;
		-y|--yes)        ASSUME_YES=1 ;;
		--web|--luci)    WANT_WEB=1 ;;
		-h|--help)
			say "openUF offline installer for OpenWrt $B_RELEASE $B_TARGET"
			say "usage: sh $0 [setup.sh options]   (setup.sh --help lists them)"
			exit 0 ;;
	esac
	printf '%s\n' "$a" >> "$ARGS_FILE"
done

if [ "$B_HEADLESS_ONLY" = 1 ]; then
	[ "$WANT_WEB" = 1 ] && die "this bundle carries no openuf/luci-app-openuf packages, so it cannot
       do the web install. Rebuild it on a machine that can reach GitHub (the
       packages come from the openUF release), or install headless."
	say "This bundle installs headless (the daemon under /opt/openuf, no LuCI page)."
	printf '%s\n' --headless >> "$ARGS_FILE"
fi
if [ ! -d "$HERE/rrb-unifi" ]; then
	printf '%s\n' --no-unifi-roaming >> "$ARGS_FILE"
fi
printf '%s\n' --no-reboot >> "$ARGS_FILE"

# ── Feeds -> the bundle's mirror, restored on every exit ───────────────────
case "$PKG" in
	opkg) FEED_FILES="/etc/opkg/distfeeds.conf /etc/opkg/customfeeds.conf" ;;
	apk)  FEED_FILES="/etc/apk/repositories.d/distfeeds.list /etc/apk/repositories.d/customfeeds.list /etc/apk/repositories" ;;
esac
SAVE=$HERE/.feeds-saved
mkdir -p "$SAVE" || die "cannot create $SAVE"

restore_feeds() {
	for f in $FEED_FILES; do
		b=$SAVE/$(echo "$f" | tr / _)
		if [ -f "$b" ]; then
			cp -p "$b" "$f" && rm -f "$b"
		elif [ -f "$b.absent" ]; then
			rm -f "$f" "$b.absent"
		fi
	done
	# The package lists still name the bundle's file:// feeds; they live in
	# RAM and are rebuilt by the next update with internet.
}

for f in $FEED_FILES; do
	b=$SAVE/$(echo "$f" | tr / _)
	if [ -f "$f" ]; then cp -p "$f" "$b" || die "cannot save $f"
	else : > "$b.absent"
	fi
done
trap 'restore_feeds' EXIT
trap 'exit 130' INT TERM

MIRROR=$HERE/mirror
case "$PKG" in
	opkg)
		: > /etc/opkg/customfeeds.conf
		{
			for p in $B_FEEDS; do
				# OpenWrt's own feed names: core (target packages), kmods, then
				# the arch feeds by directory (base, packages, luci, ...).
				case "$p" in
					*/targets/*/kmods/*)   n=openwrt_kmods ;;
					*/targets/*/packages)  n=openwrt_core ;;
					*)                     n=openwrt_${p##*/} ;;
				esac
				printf 'src/gz %s file://%s/%s\n' "$n" "$MIRROR" "$p"
			done
		} > /etc/opkg/distfeeds.conf
		;;
	apk)
		mkdir -p /etc/apk/repositories.d
		: > /etc/apk/repositories.d/customfeeds.list
		[ -f /etc/apk/repositories ] && : > /etc/apk/repositories
		{
			for p in $B_FEEDS; do
				printf '%s/%s/packages.adb\n' "$MIRROR" "$p"
			done
		} > /etc/apk/repositories.d/distfeeds.list
		;;
esac

say "Package feeds point at $MIRROR for this run (restored afterwards)."
case "$PKG" in
	opkg) opkg update || die "opkg could not read the bundle's feeds (output above)." ;;
	apk)  apk update  || die "apk could not read the bundle's feeds (output above)." ;;
esac

# ── setup.sh ────────────────────────────────────────────────────────────────
export OPENUF_SRC="$HERE/src"
[ -d "$HERE/pkgs" ] && [ "$B_HEADLESS_ONLY" != 1 ] && export OPENUF_PKG_DIR="$HERE/pkgs"
[ -d "$HERE/rrb-unifi" ] && export RRB_UNIFI_DIR="$HERE/rrb-unifi"

set --
while IFS= read -r a; do set -- "$@" "$a"; done < "$ARGS_FILE"
rm -f "$ARGS_FILE"

( cd "$HERE/src" && sh ./setup.sh "$@" )
rc=$?
restore_feeds
trap - EXIT
if [ "$rc" != 0 ]; then
	say ""
	say "setup.sh stopped (exit $rc); the device's package feeds are back as they were."
	exit "$rc"
fi
say "The device's package feeds are back as they were."

if [ -z "$REBOOT" ]; then
	if [ "$ASSUME_YES" = 1 ]; then
		REBOOT=1
	else
		printf 'Reboot now? [Y/n] '
		read -r _a </dev/tty 2>/dev/null || _a=""
		case "$_a" in [nN]*) REBOOT=0 ;; *) REBOOT=1 ;; esac
	fi
fi
if [ "$REBOOT" = 1 ]; then
	say "Rebooting in 5 seconds (Ctrl-C to stay up)."
	sleep 5
	reboot
fi
