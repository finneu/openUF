#!/bin/sh
# Build an offline installer: one tarball that installs openUF on a device with
# no internet access, with setup.sh's default answers or any of its options.
#
#   sh tools/offline-bundle.sh --release 24.10.5 --target ath79/generic
#
# Read both values off the device: DISTRIB_RELEASE and DISTRIB_TARGET in
# /etc/openwrt_release. A bundle serves exactly that pair (kernel modules load
# only on the kernel they were built for), and its installer refuses any other.
#
# Run it on a machine WITH internet; the device needs none. It holds:
#   src/              this tree, comment-stripped by dist.sh --verify (tests run)
#   mirror/           a partial mirror of the release's feeds: upstream's signed
#                     indexes and the dependency closure of everything setup.sh
#                     installs (tools/offline-feeds.py)
#   rrb-unifi/        the pinned roaming plugin release, sha256-checked against
#                     setup.sh's pin (unless --no-unifi-roaming)
#   pkgs/             openuf + luci-app-openuf (+ Halo) packages for the web
#                     install: --openuf-pkgs DIR, or downloaded from the openUF
#                     release. Without them the bundle is headless-only and its
#                     installer says so instead of failing half-way.
#   install-offline.sh, BUNDLE
#
# Options:
#   --openuf-pkgs DIR    use the .ipk/.apk files in DIR for the web install
#   --headless-only      do not include the web packages at all
#   --rrb-unifi DIR      an unpacked rrb-unifi tree instead of downloading it
#   --no-unifi-roaming   leave the roaming plugin out
#   --wpad-crypto LIB    carry only the mbedtls, wolfssl or openssl wpad/hostapd
#                        builds (about half the size; the device's installed one
#                        must match, which install-offline.sh checks first)
#   --mirror URL         an OpenWrt mirror (default https://downloads.openwrt.org)
#   --out FILE           the tarball (default openuf-offline-<release>-<target>.tar.gz)
#
# Like dist.sh --verify, the suite needs LUA_PATH: run `eval $(luarocks path
# --local)` in the same shell first.

set -e

RELEASE=""; TARGET=""; PKGS_DIR=""; HEADLESS_ONLY=0; RRB_DIR=""; ROAMING=1
MIRROR_URL=https://downloads.openwrt.org; OUT=""; WPAD_CRYPTO=""
OPENUF_RELEASE_URL=${OPENUF_RELEASE_URL:-https://api.github.com/repos/yesrab/openUF/releases/latest}

need_val() { [ "$2" -gt 0 ] || { echo "offline-bundle: $1 needs a value" >&2; exit 2; }; }
while [ $# -gt 0 ]; do
	case "$1" in
		--release)          shift; need_val --release $#; RELEASE=$1 ;;
		--target)           shift; need_val --target $#; TARGET=$1 ;;
		--openuf-pkgs)      shift; need_val --openuf-pkgs $#; PKGS_DIR=$1 ;;
		--headless-only)    HEADLESS_ONLY=1 ;;
		--rrb-unifi)        shift; need_val --rrb-unifi $#; RRB_DIR=$1 ;;
		--no-unifi-roaming) ROAMING=0 ;;
		--wpad-crypto)      shift; need_val --wpad-crypto $#; WPAD_CRYPTO=$1
			case "$WPAD_CRYPTO" in mbedtls|wolfssl|openssl) ;; *)
				echo "offline-bundle: --wpad-crypto is mbedtls, wolfssl or openssl" >&2; exit 2 ;;
			esac ;;
		--mirror)           shift; need_val --mirror $#; MIRROR_URL=$1 ;;
		--out)              shift; need_val --out $#; OUT=$1 ;;
		-h|--help)          sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
		*) echo "offline-bundle: unknown option $1 (--help lists them)" >&2; exit 2 ;;
	esac
	shift
done
[ -n "$RELEASE" ] && [ -n "$TARGET" ] || {
	echo "usage: sh tools/offline-bundle.sh --release <24.10.5> --target <ath79/generic> [options]" >&2
	echo "       (both are in the device's /etc/openwrt_release)" >&2
	exit 2
}
[ -f setup.sh ] && [ -d openuf ] || { echo "offline-bundle: run from the project root" >&2; exit 2; }

NAME=openuf-offline-$RELEASE-$(echo "$TARGET" | tr / -)
[ -n "$OUT" ] || OUT=$NAME.tar.gz
STAGE=build/offline/$NAME

fetch() {   # fetch <url> <dest>
	if command -v curl >/dev/null 2>&1; then curl -fsSL -o "$2" "$1"
	else wget -q -O "$2" "$1"; fi
}
sha256() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
	else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# ── 1. openUF itself, through the same gate as every release ────────────────
# Stale outputs first: a failed dist.sh must not leave the last run's tree to
# be packed (CLAUDE.md, "A pipeline's exit status is its last command's").
rm -rf build/offline "$OUT" "$OUT.sha256"
sh tools/dist.sh --verify > build-offline-dist.log 2>&1 || {
	tail -20 build-offline-dist.log >&2
	echo "offline-bundle: tools/dist.sh --verify failed (full log: build-offline-dist.log)" >&2
	exit 1
}
rm -f build-offline-dist.log
mkdir -p "$STAGE/src"
cp -r build/openuf "$STAGE/src/openuf"
cp install.sh setup.sh update.sh LICENSE NOTICE README.md USAGE.md "$STAGE/src/"

# ── 2. What setup.sh will ask the package manager for ──────────────────────
# Read off the shipped setup.sh and package Makefiles rather than copied here,
# so a package added to either is bundled without anyone remembering this file.
REQUIRED=$(sed -n 's/^REQUIRED="\(.*\)"$/\1/p' setup.sh)
[ -n "$REQUIRED" ] || { echo "offline-bundle: no REQUIRED= line in setup.sh" >&2; exit 1; }
# Every OPTIONAL= assignment, the conditional ones included (kmod-leds-gpio,
# luasec, the roaming plugin's ucode-mod-socket and kmod-veth): the device
# decides which it wants, the bundle has to hold them all.
OPTIONAL=$(sed -n 's/.*OPTIONAL="\(.*\)".*/\1/p' setup.sh | sed 's/\$OPTIONAL//g' | tr '\n' ' ')
# The full wpad builds the swap may pick (WANT=), and the basic builds it
# removes first, which it puts back when no full build installs -- offline
# that put-back needs the file too, or the radios are left with no hostapd.
WPAD=$(sed -n 's/.*WANT="\([^"]*\)".*/\1/p' setup.sh | tr '\n' ' ')
WPAD="$WPAD $(sed -n '/^[[:space:]]*for p in wpad-basic-/,/; do$/p' setup.sh \
	| grep -o '[a-z]*-basic[a-z-]*\|wpad-mini' | tr '\n' ' ')"
case "$WPAD" in *wpad-basic-mbedtls*) ;; *)
	echo "offline-bundle: could not read the wpad swap list out of setup.sh" >&2; exit 1 ;;
esac
if [ -n "$WPAD_CRYPTO" ]; then
	# A loop into a variable, not `case` inside $( ) (CLAUDE.md, "Shell code").
	_keep=""
	for w in $WPAD; do
		case "$w" in *-"$WPAD_CRYPTO") _keep="$_keep $w" ;; esac
	done
	WPAD=$_keep
fi
WEB=""
if [ "$HEADLESS_ONLY" = 0 ]; then
	# The packages' own dependencies, from their Makefiles (DEPENDS and
	# LUCI_DEPENDS), minus the packages the bundle carries itself.
	WEB=$(sed -n '/DEPENDS:=/,/[^\\]$/p' package/*/Makefile | grep -o '+[A-Za-z0-9._-]*' \
		| sed 's/^+//' | grep -vx 'openuf' | sort -u | tr '\n' ' ')
	WEB="$WEB uhttpd"
fi

# ── 3. Feed format, then the web install's packages ───────────────────────
# The format (apk on 25.12, opkg before) decides which release files apply,
# and whether they exist decides whether the mirror needs LuCI at all.
set -- $(python3 tools/offline-feeds.py --probe --base "$MIRROR_URL" --release "$RELEASE" --target "$TARGET")
FORMAT=${1:-}
case "$FORMAT" in apk|opkg) ;; *) echo "offline-bundle: could not read the feed format for $RELEASE $TARGET" >&2; exit 1 ;; esac
EXT=$([ "$FORMAT" = apk ] && echo apk || echo ipk)
if [ "$HEADLESS_ONLY" = 0 ]; then
	mkdir -p "$STAGE/pkgs"
	if [ -n "$PKGS_DIR" ]; then
		for f in "$PKGS_DIR"/openuf[-_][0-9]*."$EXT" "$PKGS_DIR"/luci-app-openuf[-_]*."$EXT" \
				"$PKGS_DIR"/luci-theme-halo[-_]*."$EXT"; do
			[ -f "$f" ] && cp "$f" "$STAGE/pkgs/"
		done
	else
		echo "Fetching the openUF release packages ($OPENUF_RELEASE_URL)"
		if fetch "$OPENUF_RELEASE_URL" build/offline/release.json 2>/dev/null; then
			for u in $(tr ',' '\n' < build/offline/release.json \
					| sed -n 's/.*"browser_download_url"[[:space:]]*:[[:space:]]*"\(https:[^"]*\.'"$EXT"'\)".*/\1/p'); do
				f=$(basename "$u")
				case "$f" in
					openuf[-_][0-9]*|luci-app-openuf[-_]*|luci-theme-halo[-_]*)
						fetch "$u" "$STAGE/pkgs/$f" || rm -f "$STAGE/pkgs/$f" ;;
				esac
			done
		fi
	fi
	have_openuf=$(ls "$STAGE/pkgs" 2>/dev/null | grep -c "^openuf[-_][0-9].*\.$EXT\$" || true)
	have_app=$(ls "$STAGE/pkgs" 2>/dev/null | grep -c "^luci-app-openuf[-_].*\.$EXT\$" || true)
	if [ "$have_openuf" = 0 ] || [ "$have_app" = 0 ]; then
		echo "WARNING: no openuf + luci-app-openuf .$EXT packages; the bundle installs headless only." >&2
		echo "         (--openuf-pkgs DIR supplies them; --headless-only silences this)" >&2
		rm -rf "$STAGE/pkgs"
		HEADLESS_ONLY=1
		WEB=""
	fi
fi

# ── 4. The feed mirror ─────────────────────────────────────────────────────
echo "Mirroring OpenWrt $RELEASE $TARGET feeds from $MIRROR_URL"
python3 tools/offline-feeds.py --base "$MIRROR_URL" --release "$RELEASE" --target "$TARGET" \
	--out "$STAGE/mirror" --required "$REQUIRED" --optional "$OPTIONAL $WPAD $WEB"
FEEDS=$(python3 -c 'import json,sys; print(" ".join(json.load(open(sys.argv[1]))["feeds"]))' \
	"$STAGE/mirror/MIRROR.json")

# ── 5. The roaming plugin, pinned ──────────────────────────────────────────
if [ "$ROAMING" = 1 ]; then
	RRB_REPO=$(sed -n 's/^RRB_UNIFI_REPO=\${RRB_UNIFI_REPO:-\(.*\)}$/\1/p' setup.sh)
	RRB_TAG=$(sed -n 's/^RRB_UNIFI_PINNED_TAG=\(.*\)$/\1/p' setup.sh)
	RRB_SHA=$(sed -n 's/^RRB_UNIFI_PLUGIN_SHA256=\(.*\)$/\1/p' setup.sh)
	if [ -z "$RRB_DIR" ]; then
		mkdir -p build/offline/rrb
		echo "Fetching rrb-unifi $RRB_TAG"
		fetch "https://github.com/$RRB_REPO/archive/refs/tags/$RRB_TAG.tar.gz" build/offline/rrb/rrb.tar.gz
		tar -xzf build/offline/rrb/rrb.tar.gz -C build/offline/rrb
		RRB_DIR=$(dirname "$(find build/offline/rrb -name rrb-unifi-setup -type f | head -1)")
	fi
	[ -f "$RRB_DIR/rrb-unifi-setup" ] || { echo "offline-bundle: no rrb-unifi-setup in $RRB_DIR" >&2; exit 1; }
	got=$(sha256 "$RRB_DIR/openuf-plugin/rrb-unifi.lua")
	[ "$got" = "$RRB_SHA" ] || {
		echo "offline-bundle: rrb-unifi's plugin is not the $RRB_TAG one setup.sh pins" >&2
		echo "  (sha256 $got, want $RRB_SHA); --no-unifi-roaming leaves it out" >&2
		exit 1
	}
	mkdir -p "$STAGE/rrb-unifi"
	# The tool and the four files setup.sh checks for; not its tests.
	cp "$RRB_DIR/rrb-unifi-setup" "$RRB_DIR/rrb-unifi.uc" "$RRB_DIR/rrb-unifi.init" \
		"$RRB_DIR/rrb-unifi.config" "$RRB_DIR/LICENSE" "$RRB_DIR/README.md" "$STAGE/rrb-unifi/"
	mkdir -p "$STAGE/rrb-unifi/openuf-plugin"
	cp "$RRB_DIR/openuf-plugin/rrb-unifi.lua" "$STAGE/rrb-unifi/openuf-plugin/"
fi

# ── 6. Installer, description, tarball ─────────────────────────────────────
cp tools/offline-install.sh "$STAGE/install-offline.sh"
{
	echo "release=$RELEASE"
	echo "target=$TARGET"
	echo "format=$FORMAT"
	echo "headless_only=$HEADLESS_ONLY"
	echo "roaming=$ROAMING"
	echo "feeds=$FEEDS"
	echo "openuf=$(cat "$STAGE/src/openuf/BUILD" 2>/dev/null)"
} > "$STAGE/BUNDLE"
cat > "$STAGE/README-OFFLINE.txt" <<EOF
openUF offline installer for OpenWrt $RELEASE ($TARGET, $FORMAT)

On the device, as root, with this tarball copied to /tmp:

  cd /tmp && tar -xzf $NAME.tar.gz && rm $NAME.tar.gz
  sh /tmp/$NAME/install-offline.sh

or straight from a PC over SSH, so the device never holds the tarball and the
unpacked tree at once (/tmp is RAM):

  ssh root@<device> 'tar -xzf - -C /tmp' < $NAME.tar.gz
  ssh -t root@<device> sh /tmp/$NAME/install-offline.sh

That is setup.sh with its default answers asked interactively; every setup.sh
option works (sh /tmp/$NAME/src/setup.sh --help), e.g.

  sh /tmp/$NAME/install-offline.sh --yes --controller 192.168.1.2

No internet is needed. The package feeds point at this directory during the
run and are restored afterwards. $([ "$HEADLESS_ONLY" = 1 ] && echo "This bundle installs headless (no LuCI page).")
EOF

if tar --version 2>/dev/null | grep -q GNU; then
	tar -C build/offline --owner=0 --group=0 --sort=name -czf "$OUT" "$NAME"
else
	tar -C build/offline -czf "$OUT" "$NAME"
fi
echo "$(sha256 "$OUT")  $(basename "$OUT")" > "$OUT.sha256"
echo ""
echo "$OUT  $(wc -c < "$OUT" | tr -d ' ') bytes  (OpenWrt $RELEASE $TARGET, $FORMAT$([ "$HEADLESS_ONLY" = 1 ] && echo ', headless only'))"
cat "$OUT.sha256"
