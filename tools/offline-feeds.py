#!/usr/bin/env python3
# A partial mirror of one OpenWrt release's package feeds, for an offline install.
#
#   python3 tools/offline-feeds.py --release 24.10.5 --target ath79/generic \
#       --out build/offline/mirror --required "lua lua-cjson ..." --optional "lldpd ..."
#
# Run by tools/offline-bundle.sh; standard library only, so it runs on any dev
# machine with a python3.
#
# What it keeps, and why it is enough for the device's own package manager:
#
# - Every feed's index exactly as upstream published it (Packages.gz +
#   Packages.sig for opkg, packages.adb for apk), byte for byte, at the same
#   path below the mirror root as below downloads.openwrt.org. The device then
#   verifies the index signature against its own /etc/opkg/keys or
#   /etc/apk/keys as it would online -- nothing here asks it to trust an
#   unsigned file. The index lists thousands of packages the mirror does not
#   hold; that is harmless because only the dependency closure of what openUF
#   asks for is ever requested.
# - The package files of that closure, each checked against the index's sha256
#   (opkg) before it is kept. apk's index carries no file hash in a form worth
#   re-deriving here; apk verifies every file against the signed index itself.
#
# The closure is resolved over ALL feeds of the release (target packages,
# kmods, base, packages, luci, routing, ...) because a dependency routinely
# crosses feeds: lua-openssl (packages) -> libopenssl3 (base), kmod-veth ->
# kernel (target). A dependency satisfied only through a virtual name pulls
# in every provider: which one the device already has is not knowable here, and
# guessing wrong leaves a device that cannot resolve the install offline.
#
# apk's index is ADB, apk-tools 3's binary format, not text. The reader below
# covers exactly what an index needs (objects, arrays, blobs, ints) and checks
# itself against the feed's index.json, which upstream publishes beside
# packages.adb with every name and version: a parse that disagrees with it is
# a refusal, not a mirror built from misread dependencies.

import argparse
import gzip
import hashlib
import json
import os
import re
import struct
import sys
import urllib.request
import zlib

UA = "openuf-offline-bundle"


def fetch(url):
	req = urllib.request.Request(url, headers={"User-Agent": UA})
	with urllib.request.urlopen(req, timeout=120) as r:
		return r.read()


def fetch_opt(url):
	try:
		return fetch(url)
	except urllib.error.HTTPError as e:
		if e.code == 404:
			return None
		raise


def subdirs(url):
	# downloads.openwrt.org's directory listing: relative hrefs ending in "/".
	html = fetch(url).decode("utf-8", "replace")
	return sorted(set(m for m in re.findall(r'href="([A-Za-z0-9._+-]+)/"', html)))


# ── ADB (apk-tools 3) ──────────────────────────────────────────────────────

ADB_TYPE_SPECIAL, ADB_TYPE_INT, ADB_TYPE_INT_32, ADB_TYPE_INT_64 = 0x0, 0x1, 0x2, 0x3
ADB_TYPE_BLOB_8, ADB_TYPE_BLOB_16, ADB_TYPE_BLOB_32 = 0x8, 0x9, 0xA
ADB_TYPE_ARRAY, ADB_TYPE_OBJECT = 0xD, 0xE
# Index schema (apk-tools src/apk_adb.h): the root object's field 2 is the
# package array; a package's 1 name, 2 version, 13 file size, 15 depends,
# 16 provides; a dependency's 1 name, 2 version, 3 match flags.
NDX_PACKAGES = 2
PI_NAME, PI_VERSION, PI_FILE_SIZE, PI_DEPENDS, PI_PROVIDES = 1, 2, 13, 15, 16
DEP_NAME, DEP_VERSION, DEP_MATCH = 1, 2, 3
APK_VERSION_CONFLICT = 16


def adb_packages(raw):
	if raw[:4] == b"ADBd":
		raw = zlib.decompressobj(-15).decompress(raw[4:])
	if raw[:4] != b"ADB." or raw[4:8] != b"indx":
		raise ValueError("not an apk index (magic %r)" % raw[:8])
	type_size, = struct.unpack_from("<I", raw, 8)
	if type_size >> 30 != 0:
		raise ValueError("first ADB block is not the database block")
	db = raw[12:8 + (type_size & 0x3FFFFFFF)]

	def u32(o):
		return struct.unpack_from("<I", db, o)[0]

	def val(v):
		t, x = v >> 28, v & 0x0FFFFFFF
		if t == ADB_TYPE_SPECIAL:
			return None
		if t == ADB_TYPE_INT:
			return x
		if t == ADB_TYPE_INT_32:
			return u32(x)
		if t == ADB_TYPE_INT_64:
			return struct.unpack_from("<Q", db, x)[0]
		if t == ADB_TYPE_BLOB_8:
			return db[x + 1:x + 1 + db[x]].decode()
		if t == ADB_TYPE_BLOB_16:
			n, = struct.unpack_from("<H", db, x)
			return db[x + 2:x + 2 + n].decode()
		if t == ADB_TYPE_BLOB_32:
			return db[x + 4:x + 4 + u32(x)].decode()
		if t in (ADB_TYPE_ARRAY, ADB_TYPE_OBJECT):
			# Slot 0 holds the slot count, itself included.
			return [u32(x + 4 * i) for i in range(u32(x))]
		raise ValueError("unknown ADB value type %x" % t)

	def field(obj, i):
		return val(obj[i]) if i < len(obj) else None

	def deplist(obj, i):
		out = []
		for dv in (field(obj, i) or [0])[1:]:
			d = val(dv)
			match = field(d, DEP_MATCH) or 0
			if match & APK_VERSION_CONFLICT:
				continue
			out.append(field(d, DEP_NAME))
		return out

	root = val(u32(4))
	pkgs = []
	for pv in (field(root, NDX_PACKAGES) or [0])[1:]:
		o = val(pv)
		name, ver = field(o, PI_NAME), field(o, PI_VERSION)
		pkgs.append({
			"name": name, "version": ver,
			"file": "%s-%s.apk" % (name, ver),
			"size": field(o, PI_FILE_SIZE) or 0,
			"sha256": None,
			"depends": [[d] for d in deplist(o, PI_DEPENDS)],
			"provides": deplist(o, PI_PROVIDES),
		})
	return pkgs


# ── opkg Packages ──────────────────────────────────────────────────────────

def depname(s):
	# "liblua5.1.5 (>= 5.1.5)" -> "liblua5.1.5"; "kernel (=6.6.119-1-...)" -> "kernel"
	return s.strip().split(" ")[0].split("(")[0].strip()


def opkg_packages(text):
	pkgs = []
	for stanza in text.split("\n\n"):
		f = {}
		key = None
		for line in stanza.split("\n"):
			if line[:1] in (" ", "\t"):
				continue
			if ":" in line:
				key, v = line.split(":", 1)
				f[key] = v.strip()
		if "Package" not in f:
			continue
		deps = []
		for alt in filter(None, (x.strip() for x in f.get("Depends", "").split(","))):
			deps.append([depname(a) for a in alt.split("|")])
		pkgs.append({
			"name": f["Package"], "version": f.get("Version", ""),
			"file": f.get("Filename", ""),
			"size": int(f.get("Size", "0") or 0),
			"sha256": f.get("SHA256sum"),
			"depends": deps,
			"provides": [depname(p) for p in f.get("Provides", "").split(",") if p.strip()],
		})
	return pkgs


# ── main ───────────────────────────────────────────────────────────────────

def main():
	ap = argparse.ArgumentParser()
	ap.add_argument("--base", default="https://downloads.openwrt.org")
	ap.add_argument("--release", required=True)
	ap.add_argument("--target", required=True)
	ap.add_argument("--out")
	ap.add_argument("--probe", action="store_true",
		help="print '<format> <arch>' (apk or opkg) and exit, mirroring nothing")
	ap.add_argument("--required", default="")
	ap.add_argument("--optional", default="")
	a = ap.parse_args()

	if not re.fullmatch(r"[0-9][0-9A-Za-z.-]*", a.release):
		sys.exit("offline-feeds: release must look like 24.10.5, got %r" % a.release)
	if not re.fullmatch(r"[a-z0-9_-]+/[a-z0-9_-]+", a.target):
		sys.exit("offline-feeds: target must look like ath79/generic, got %r" % a.target)

	rel = "releases/%s" % a.release
	try:
		profiles = json.loads(fetch("%s/%s/targets/%s/profiles.json" % (a.base, rel, a.target)))
	except urllib.error.HTTPError as e:
		sys.exit("offline-feeds: no %s/%s/targets/%s/profiles.json (HTTP %d) -- is the "
			"release/target pair right?" % (a.base, rel, a.target, e.code))
	arch = profiles["arch_packages"]
	if a.probe:
		base = "%s/%s/packages/%s/base" % (a.base, rel, arch)
		fmt = "apk" if fetch_opt(base + "/packages.adb") is not None else "opkg"
		print(fmt, arch)
		return
	if not a.out:
		sys.exit("offline-feeds: --out is required")

	# The feeds the device's distfeeds file names, by path below the mirror.
	feeds = ["%s/targets/%s/packages" % (rel, a.target)]
	kmods = subdirs("%s/%s/targets/%s/kmods/" % (a.base, rel, a.target))
	if len(kmods) != 1:
		sys.exit("offline-feeds: expected exactly one kmods/ directory for %s, found %r"
			% (a.target, kmods))
	feeds.append("%s/targets/%s/kmods/%s" % (rel, a.target, kmods[0]))
	for f in subdirs("%s/%s/packages/%s/" % (a.base, rel, arch)):
		feeds.append("%s/packages/%s/%s" % (rel, arch, f))

	fmt = None
	index = {}     # name -> package record (first feed wins; names do not repeat in practice)
	provides = {}  # virtual name -> [package names]
	feed_files = []
	for feed in feeds:
		url = "%s/%s" % (a.base, feed)
		adb = fetch_opt(url + "/packages.adb")
		if adb is not None:
			fmt = fmt or "apk"
			pkgs = adb_packages(adb)
			# Self-check against the plain-JSON list upstream publishes beside it.
			# index.json names a library by its ABI-less name ("libgcc" for the
			# package libgcc1, which PROVIDES libgcc), so an entry matches by
			# name or by a provided name at the same version.
			ij = fetch_opt(url + "/index.json")
			if ij is not None:
				want = json.loads(ij)["packages"]
				got = set()
				for p in pkgs:
					got.add((p["name"], p["version"]))
					for v in p["provides"]:
						got.add((v, p["version"]))
				bad = sorted((k, v) for k, v in want.items() if (k, v) not in got)
				if bad or len(want) != len(pkgs):
					sys.exit("offline-feeds: the ADB reader disagrees with %s/index.json "
						"(%d vs %d packages; first differences %r) -- refusing to build a "
						"mirror from a misread index" % (feed, len(pkgs), len(want), bad[:5]))
			files = {"packages.adb": adb}
		else:
			gz = fetch_opt(url + "/Packages.gz")
			if gz is None:
				print("  (feed %s has no index; skipped)" % feed, file=sys.stderr)
				continue
			fmt = fmt or "opkg"
			pkgs = opkg_packages(gzip.decompress(gz).decode("utf-8", "replace"))
			files = {"Packages.gz": gz}
			# What opkg update fetches; the uncompressed Packages would only add
			# megabytes nothing reads.
			sig = fetch_opt(url + "/Packages.sig")
			if sig is not None:
				files["Packages.sig"] = sig
		for name, b in files.items():
			dst = os.path.join(a.out, feed, name)
			os.makedirs(os.path.dirname(dst), exist_ok=True)
			with open(dst, "wb") as fh:
				fh.write(b)
		feed_files.append(feed)
		for p in pkgs:
			p["feed"] = feed
			index.setdefault(p["name"], p)
			for v in p["provides"]:
				provides.setdefault(v, []).append(p["name"])
		print("  %-60s %5d packages" % (feed, len(pkgs)), file=sys.stderr)

	def candidates(name):
		if name in index:
			return [name]
		return sorted(set(provides.get(name, [])))

	required = a.required.split()
	optional = a.optional.split()
	missing_required = [n for n in required if not candidates(n)]
	if missing_required:
		sys.exit("offline-feeds: %s %s/%s has no package for: %s"
			% (a.release, a.target, arch, " ".join(missing_required)))
	absent_optional = [n for n in optional if not candidates(n)]

	keep = {}
	unresolved = set()
	queue = [n for n in required + optional if candidates(n)]
	while queue:
		n = queue.pop()
		for c in candidates(n):
			if c in keep:
				continue
			keep[c] = index[c]
			for alts in index[c]["depends"]:
				hit = [x for x in alts if candidates(x)]
				if not hit:
					unresolved.add(" | ".join(alts))
					continue
				queue.append(hit[0])

	total = 0
	for name in sorted(keep):
		p = keep[name]
		dst = os.path.join(a.out, p["feed"], p["file"])
		if not os.path.exists(dst):
			b = fetch("%s/%s/%s" % (a.base, p["feed"], p["file"]))
			if p["sha256"] and hashlib.sha256(b).hexdigest() != p["sha256"]:
				sys.exit("offline-feeds: %s does not match its index sha256" % p["file"])
			with open(dst, "wb") as fh:
				fh.write(b)
		total += os.path.getsize(dst)

	manifest = {
		"release": a.release, "target": a.target, "arch": arch, "format": fmt,
		"base": a.base, "feeds": feed_files,
		"packages": {n: keep[n]["version"] for n in sorted(keep)},
		"absent_optional": absent_optional,
		"unresolved": sorted(unresolved),
		"bytes": total,
	}
	with open(os.path.join(a.out, "MIRROR.json"), "w") as fh:
		json.dump(manifest, fh, indent=1, sort_keys=True)
	print("  %d packages, %d KB (%s, %s)" % (len(keep), total // 1024, fmt, arch), file=sys.stderr)
	if absent_optional:
		print("  not in this release (their feature stays off): %s" % " ".join(absent_optional),
			file=sys.stderr)
	if unresolved:
		# libc and kernel are part of every image and published in no feed
		# (24.10); reported, not fatal. Anything else here is worth a look.
		print("  dependencies no feed provides (must already be in the firmware): %s"
			% ", ".join(sorted(unresolved)), file=sys.stderr)


if __name__ == "__main__":
	main()
