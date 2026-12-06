--[[
	HP MSM460 hardware profile.

	⚠️  NOT verified on real hardware beyond one install (2026-12-06), which
	ran under generic-dualband-ap and showed why this map exists: that
	profile names eth1, this board has no eth1, so announce.lua broadcast its
	invented fallback identity (MAC 24:a4:3c:00:d3:ad, IP 192.168.1.1) and
	inform.lua informed as 00:00:00:00:00:00 / 0.0.0.0 -- the controller
	listed TWO pending "U6 IW" devices, neither of them adoptable.

	Facts read from the OpenWrt source tree (openwrt-24.10, target mpc85xx,
	read 2026-12-06), each re-checkable:
	  • target/linux/mpc85xx/files/arch/powerpc/boot/dts/msm460.dts
	        compatible "hpe,msm460"; enet0 is the ONLY ethernet enabled
	        (enet1/enet2 status = "disabled"); label-mac-device = enet0;
	        the procd LED aliases led-boot/-failsafe/-running/-upgrade all
	        point at system_green; two PCIe wifi@0,0 nodes (pci0, pci1)
	  • target/linux/mpc85xx/base-files/etc/board.d/02_network
	        hpe,msm460) ucidef_set_interface_lan "eth0" -- LAN only, no WAN
	  • target/linux/mpc85xx/base-files/etc/board.d/01_leds
	        green:lan on a netdev trigger for eth0
	  • target/linux/mpc85xx/image/p1020.mk, Device/hpe_msm460
	        On 25.12 the same image also carries the MSM430 and MSM466 titles:
	        one DTS, one board name, so this one map serves all three.
	        ⚠️ Only the MSM460 has been run; the other two are assumed to
	        share its single socket because they share its DTS.

	Hardware: Freescale P1020 (PowerPC), ONE gigabit socket (PoE in), two
	Atheros 802.11n radios on PCIe (ath9k). No switch chip: the socket is
	the SoC's own ethernet MAC, eth0, a member of br-lan.

	=== The two radios and their bands -- check after install ===

	OpenWrt's `wifi config` (wifi-scripts lib/wifi/mac80211.uc, bands_order
	"6G", "5G", "2G") gives every radio the HIGHEST band it supports. The
	MSM460's first radio is dual-band capable and its second is 5 GHz, so a
	fresh config can put BOTH on 5 GHz, and the controller then sees no
	2.4 GHz radio at all.
	⚠️ Which phy is the dual-band one is not in the DTS. On the device:
	    iw phy phy0 info | grep -q '2412 MHz' && echo phy0 does 2.4
	    iw phy phy1 info | grep -q '2412 MHz' && echo phy1 does 2.4
	and set that radio to 2.4 GHz before adopting:
	    uci set wireless.radioN.band=2g; uci set wireless.radioN.channel=auto
	    uci commit wireless; wifi
	openUF reads each radio's band from its own UCI `band`, so nothing here
	depends on which radio that is.

	Presented to the controller as a U6-InWall (ufmodel/u6iw.lua), the
	validated identity. The radios are 802.11n: ucihelper.clamp_htmode asks
	`iw phy` what each can do and lowers a pushed HE/VHT mode to HT, so the
	controller's WiFi 6 settings land as the widest HT mode the radio has.
]]--

local dev = {}
dev.conf = {}

-- The DTS compatible string, as /tmp/sysinfo/board_name reports it. Keep it
-- on ONE line -- setup.sh's map_boards() parses it with sed.
dev.openwrt_boards = {"hpe,msm460"}

-- lan_cpueth is "br-lan", the LAN bridge
-- (docs/agents/device-maps.md, "lan_cpueth decides the device's IDENTITY").
-- Its MAC is the identity the controller adopts: with eth0 the only member
-- and nothing else that could join it, br-lan carries eth0's MAC (the label
-- MAC, DTS label-mac-device = enet0) for good -- no member can leave and
-- move it, unlike the two-socket boards. It is also where the management
-- address lives (netconfig.lua), and the trunk a tagged SSID's VLAN hangs
-- off ("br-lan.20"; the stock bridge is not VLAN-filtering).
dev.conf.net = {
	lan_name	= "lan",
	lan_cpueth	= "br-lan",
	lan_vlanid	= 1,
	-- No wan_cpueth: board.d gives this board no WAN at all. Its only reader
	-- is inform.lua's fallback port table, used when `ports` is absent.

	-- The one socket on the case. idx 1 is the UniFi port_idx the controller
	-- keys per-port settings on; pinned, never renumbered.
	ports = {
		{idx = 1, ifname = "eth0"},
	},

	-- The uplink is the bridge port the gateway's MAC was learned on
	-- (sysinfo.uplink_netdev). With one socket that can only be eth0 -- but
	-- it is still detected rather than declared, so a wireless uplink
	-- (backhaul.lua) is not contradicted by a fixed flag.
	uplink_detect = "fdb",
}

-- Status LED for Locate and Manage > LED. The only non-link light is
-- system_green ("green:power"), and procd claims it through all four DTS
-- aliases. Taken anyway, the openwrt-one map's trade: diag.sh leaves the
-- running LED steady on once the board is up and does not touch it again
-- outside failsafe and sysupgrade. green:lan (eth0 link) and green:wlan-1/-2
-- (phy0tpt/phy1tpt) are activity lights and the wrong thing to blink.
-- ⚠️ Confirm the name with `ls /sys/class/leds` on the device.
dev.conf.led = "green:power"

-- dev.conf.vlan is deliberately ABSENT: there is no switch (see openwrt-one.lua
-- for the same shape). Per-port VLAN on the single socket would move the
-- uplink itself and is never offered for it.

-- UniFi configuration
dev.openuf = {}

dev.openuf.uap = {
	ufmodel		= "u6iw",
	-- radio0 and radio1 in the PCIe order of the DTS (pci0, pci1). Which one
	-- is 2.4 GHz depends on the UCI `band` -- see the header.
	hwassign	= {"radio0", "radio1"},
}

return dev
