--[[
	AES-128-CBC and AES-128-GCM wrappers.

	Backend selection (in priority order):
	  1. lua-openssl (require "openssl") — preferred. apk package "lua-openssl"
	     on OpenWrt 25.12+. In-process, supports both CBC and GCM.
	  2. luacrypto  (require "crypto")   — legacy. Only on older OpenWrt where the
	     "luacrypto" package still exists (dropped from the 25.12 feeds).
	  3. aeslua.lua — AES-128-CBC in plain Lua, when there is neither: a
	     development machine or a broken install. CBC only (GCM needs
	     lua-openssl), slow, not constant-time, and announced on stderr. It
	     is NOT the openssl(1) command, which this module never runs.

	All keys and IVs are passed as 32-char hex strings (16 raw bytes).
	Plaintext and ciphertext are Lua binary strings.
]]--

local M = {}

M.DEFAULT_KEY = "ba86f2bbe107c7c57eb5f2690775c712"

-- Injectable for tests: override to return deterministic IVs
M._random_bytes = nil

-- Convert 32-char hex string → 16-byte binary string
function M.hex_to_bin(hex)
	return (hex:gsub("..", function(h) return string.char(tonumber(h, 16)) end))
end

-- Convert binary string → hex string
function M.bin_to_hex(bin)
	return (bin:gsub(".", function(c) return string.format("%02x", string.byte(c)) end))
end

-- Generate a random binary string of `len` bytes (default 16)
function M.random_iv(len)
	len = len or 16
	if M._random_bytes then
		return M._random_bytes(len)
	end
	-- Try /dev/urandom (available on Linux and macOS)
	local f = io.open("/dev/urandom", "rb")
	if f then
		local bytes = f:read(len)
		f:close()
		if bytes and #bytes == len then return bytes end
	end
	-- No fallback to math.random seeded from os.time(): an IV anyone can
	-- guess from the clock is worse than an inform that is not sent.
	error("crypto: /dev/urandom unreadable -- no IV")
end

-- PKCS#7 pad to block boundary
local function pkcs7_pad(data, blocksize)
	blocksize = blocksize or 16
	local pad = blocksize - (#data % blocksize)
	return data .. string.rep(string.char(pad), pad)
end

-- Strip PKCS#7 padding; raises error on invalid padding
local function pkcs7_unpad(data)
	if #data == 0 then error("pkcs7_unpad: empty input") end
	local pad = string.byte(data, #data)
	if pad < 1 or pad > 16 then
		error("pkcs7_unpad: invalid padding byte " .. tostring(pad))
	end
	for i = #data - pad + 1, #data do
		if string.byte(data, i) ~= pad then
			error("pkcs7_unpad: padding mismatch at byte " .. i)
		end
	end
	return data:sub(1, #data - pad)
end

-- Backend detection. lua-openssl is preferred; luacrypto is a legacy fallback.
--
-- luacrypto is only looked for without lua-openssl, and only as the C module
-- it is: Lua's default package.path includes "./?.lua", and the daemons run
-- from /opt/openuf, so require("crypto") resolved right back to this file and
-- loaded a second copy of it into package.loaded for the life of the process.
-- package.path is emptied for that one require. The shape check stays as a
-- belt: this module's own table has no `encrypt`.
local _ossl_ok,   _ossl    = pcall(require, "openssl")
local _crypto_ok, _lcrypto = false, nil
if not _ossl_ok then
	local path = package.path
	package.path = ""
	_crypto_ok, _lcrypto = pcall(require, "crypto")
	package.path = path
	_crypto_ok = _crypto_ok and type(_lcrypto) == "table" and type(_lcrypto.encrypt) == "function"
end

-- No AES binding at all. There used to be an openssl(1) CLI fallback here; it
-- put the authkey on a command line (readable in /proc by any local user) and
-- the plaintext inform in /tmp, and it was removed for that (PR #6,
-- 2026-11-17). What stands in now is aeslua.lua: the same cipher in plain
-- Lua, so the key never leaves the process and the code runs wherever Lua
-- does -- which matters on a development machine, where no lua-openssl rock
-- exists for a current Lua and the whole suite otherwise cannot encrypt.
--
-- lua-openssl is a hard dependency on a device (Makefile DEPENDS,
-- install.sh), so a device that gets here has a broken install: said once,
-- on stderr, because the plain-Lua cipher is slow and not constant-time and
-- has no GCM, without which no controller finishes an adoption.
local _aeslua, _aeslua_said = nil, false
local function _fallback()
	if not _aeslua then
		for _, p in ipairs({"aeslua.lua", "openuf/aeslua.lua"}) do
			local f = io.open(p, "r")
			if f then f:close(); _aeslua = dofile(p); break end
		end
		if not _aeslua then
			error("crypto: no AES binding (install lua-openssl), and aeslua.lua is not beside this file")
		end
	end
	if not _aeslua_said and not OPENUF_TEST_MODE then
		_aeslua_said = true
		io.stderr:write("crypto: no AES binding -- using the built-in plain-Lua AES-128-CBC "
			.. "(slow, not constant-time, no GCM). Install lua-openssl.\n")
	end
	return _aeslua
end

-- AES-128-CBC encrypt
-- key_hex: 32-char hex string
-- iv: 16-byte binary string (from M.random_iv())
-- plaintext: binary string
-- returns: ciphertext binary string (PKCS#7 padded)
function M.aes_cbc_encrypt(key_hex, iv, plaintext)
	local padded = pkcs7_pad(plaintext, 16)
	local key = M.hex_to_bin(key_hex)
	if _ossl_ok then
		-- lua-openssl: pad ourselves (padding(false)) so the wire format matches
		-- the controller, which PKCS#7-pads then encrypts with no extra padding.
		local ctx = _ossl.cipher.get("aes-128-cbc"):new(true, key, iv)
		ctx:padding(false)
		return ctx:update(padded) .. ctx:final()
	elseif _crypto_ok then
		-- luacrypto: encrypt(algo, data, key, iv[, raw])
		-- Pass raw=true (or omit for raw binary output depending on version)
		local ok, result = pcall(_lcrypto.encrypt, "aes-128-cbc", padded, key, iv, true)
		if not ok then
			-- Some versions don't take the raw flag; try without
			result = _lcrypto.encrypt("aes-128-cbc", padded, key, iv)
			-- Raw or base64, decided by length, not by guessing from the
			-- bytes: with no padding added, raw ciphertext is exactly as long
			-- as the padded input, and its bytes can by chance all be
			-- base64 letters. Anything else must decode to that length.
			if type(result) == "string" and #result ~= #padded then
				local ok2, dec = pcall(function() return require("mime").unb64(result) end)
				if not (ok2 and type(dec) == "string" and #dec == #padded) then
					error("crypto: luacrypto returned neither raw nor base64 ciphertext")
				end
				result = dec
			end
		end
		return result
	else
		return _fallback().cbc_encrypt(key, iv, padded)
	end
end

-- AES-128-CBC decrypt
-- key_hex: 32-char hex string
-- iv: 16-byte binary string
-- ciphertext: binary string
-- returns: plaintext binary string (PKCS#7 stripped)
function M.aes_cbc_decrypt(key_hex, iv, ciphertext)
	local key = M.hex_to_bin(key_hex)
	if _ossl_ok then
		local ctx = _ossl.cipher.get("aes-128-cbc"):new(false, key, iv)
		ctx:padding(false)
		return pkcs7_unpad(ctx:update(ciphertext) .. ctx:final())
	elseif _crypto_ok then
		local ok, result = pcall(_lcrypto.decrypt, "aes-128-cbc", ciphertext, key, iv, true)
		if not ok then
			result = _lcrypto.decrypt("aes-128-cbc", ciphertext, key, iv)
		end
		return pkcs7_unpad(result)
	else
		return pkcs7_unpad(_fallback().cbc_decrypt(key, iv, ciphertext))
	end
end

-- ── AES-128-GCM ────────────────────────────────────────────────────────────
--
-- The TNBU header (40 bytes) is GCM's AAD: authenticated, not encrypted. The
-- native path feeds it with ctx:update(aad, true), and that second argument
-- only exists from lua-openssl 0.9.2 on (upstream commit 66cd473, "support use
-- AAD in GCM mode"). 0.8.5 -- what OpenWrt 24.10 ships -- ignores it and
-- ENCRYPTS the header as plaintext: the ciphertext comes out 40 bytes long and
-- the tag covers no AAD. Every GCM inform from such a device is undecryptable,
-- and every GCM answer unreadable. It surfaced on a real HP MSM460 (24.10.6,
-- 2026-12-06): adopted over CBC with the default key, then the controller's
-- mgmt_cfg turned on use_aes_gcm and logged "inform decryption failed ...
-- GeneralSecurityException" with either key on every inform after, the
-- device seeing HTTP 400. The 25.12 lab APs carry 0.10 and never showed it.
--
-- So the native GCM is not trusted blindly: on first use it must reproduce a
-- known-answer vector (pycryptodome's, the same one tests/test_crypto.lua
-- holds). When it does not, GCM is assembled here from lua-openssl's plain
-- AES-128-ECB, which every version has: the CTR keystream from ECB on the
-- counter blocks, and GHASH in Lua (NIST SP 800-38D; the 4-bit table method
-- of mbedtls' gcm.c). That path has to pass the same vector, or GCM is
-- reported unavailable -- a device that cannot do GCM correctly is better
-- off saying so than sending packets the controller silently rejects.

local KAT_KEY = "000102030405060708090a0b0c0d0e0f"
local KAT_IV  = "101112131415161718191a1b1c1d1e1f"
local KAT_PT  = '{"_type":"state","probe":42}'
local KAT_CT  = "bebca8c204c241aaec3ab0f6c05b4af5d9df50ed0264c2da93b2b5eb"
local KAT_TAG = "245b6d60f69b94d3d94bc4e46ac809a7"
local function kat_aad()
	local t = {}
	for i = 0, 39 do t[#t + 1] = string.char(i) end
	return table.concat(t)
end

local function native_gcm_encrypt(key, iv, plaintext, aad)
	-- The TNBU IV field is 16 bytes; OpenSSL GCM defaults to a 12-byte
	-- nonce, so SET_IVLEN must precede init to accept the full IV.
	local C   = _ossl.cipher
	local ctx = C.get("aes-128-gcm"):encrypt_new()
	ctx:ctrl(C.EVP_CTRL_GCM_SET_IVLEN, #iv)
	ctx:init(key, iv)
	ctx:padding(false)
	if aad and #aad > 0 then ctx:update(aad, true) end  -- true = AAD, not plaintext
	local ct  = ctx:update(plaintext) .. ctx:final()
	local tag = ctx:ctrl(C.EVP_CTRL_GCM_GET_TAG, 16)
	return ct, tag
end

local function native_gcm_decrypt(key, iv, ciphertext, tag, aad)
	local C   = _ossl.cipher
	local ctx = C.get("aes-128-gcm"):decrypt_new()
	ctx:ctrl(C.EVP_CTRL_GCM_SET_IVLEN, #iv)
	ctx:init(key, iv)
	ctx:padding(false)
	if aad and #aad > 0 then ctx:update(aad, true) end
	local pt = ctx:update(ciphertext)
	ctx:ctrl(C.EVP_CTRL_GCM_SET_TAG, tag)
	local final = ctx:final()  -- verifies the tag; falsy on mismatch
	if not final then error("aes_gcm_decrypt: authentication tag verification failed") end
	return pt .. final
end

-- GCM from AES-128-ECB + GHASH in Lua -----------------------------------------

local _bit
local function B()
	if not _bit then
		local util = package.loaded["openuf.util"]
			or assert(loadfile("util.lua") or loadfile("openuf/util.lua"))()
		_bit = util.bit()
	end
	return _bit
end

local function ecb(key, blocks)
	-- AES-128 for the inform, AES-256 for remotelog's syslog seal.
	local ctx = _ossl.cipher.get(#key == 32 and "aes-256-ecb" or "aes-128-ecb"):new(true, key)
	ctx:padding(false)
	return ctx:update(blocks) .. ctx:final()
end

-- 16 bytes <-> four 32-bit words, most significant first.
local function words(s, i)
	local a1, a2, a3, a4, b1, b2, b3, b4, c1, c2, c3, c4, d1, d2, d3, d4 = s:byte(i, i + 15)
	return a1 * 16777216 + a2 * 65536 + a3 * 256 + a4,
		b1 * 16777216 + b2 * 65536 + b3 * 256 + b4,
		c1 * 16777216 + c2 * 65536 + c3 * 256 + c4,
		d1 * 16777216 + d2 * 65536 + d3 * 256 + d4
end

local function wbytes(w)
	local band, rshift = B().band, B().rshift
	return string.char(band(rshift(w, 24), 255), band(rshift(w, 16), 255),
		band(rshift(w, 8), 255), band(w, 255))
end

-- The reduction constants for a 4-bit shift (mbedtls gcm.c, last4), placed
-- in the top 16 bits of the most significant word.
local LAST4 = {0x0000, 0x1c20, 0x3840, 0x2460, 0x7080, 0x6ca0, 0x48c0, 0x54e0,
	0xe100, 0xfd20, 0xd940, 0xc560, 0x9180, 0x8da0, 0xa9c0, 0xb5e0}

-- The 16 multiples of H by a nibble, each as four words.
local function gcm_table(h)
	local b = B()
	local bxor, band, rshift, lshift = b.bxor, b.band, b.rshift, b.lshift
	local T = {}
	local w1, w2, w3, w4 = words(h, 1)
	T[0] = {0, 0, 0, 0}
	T[8] = {w1, w2, w3, w4}
	local i = 4
	while i > 0 do
		-- V >>= 1 with the GCM reduction when bit 127 falls off.
		local carry = band(w4, 1)
		w4 = bxor(rshift(w4, 1), lshift(band(w3, 1), 31))
		w3 = bxor(rshift(w3, 1), lshift(band(w2, 1), 31))
		w2 = bxor(rshift(w2, 1), lshift(band(w1, 1), 31))
		w1 = rshift(w1, 1)
		if carry ~= 0 then w1 = bxor(w1, 0xe1000000) end
		T[i] = {w1, w2, w3, w4}
		i = i / 2
	end
	i = 2
	while i <= 8 do
		for j = 1, i - 1 do
			local a, c = T[i], T[j]
			T[i + j] = {bxor(a[1], c[1]), bxor(a[2], c[2]), bxor(a[3], c[3]), bxor(a[4], c[4])}
		end
		i = i * 2
	end
	return T
end

-- X * H, X given as four words; returns four words.
local function gcm_mult(T, x1, x2, x3, x4)
	local b = B()
	local bxor, band, rshift, lshift = b.bxor, b.band, b.rshift, b.lshift
	local xw = {x1, x2, x3, x4}
	local z1, z2, z3, z4 = 0, 0, 0, 0
	local first = true
	for i = 15, 0, -1 do
		local byte = band(rshift(xw[math.floor(i / 4) + 1], 8 * (3 - i % 4)), 255)
		local lo, hi = band(byte, 15), rshift(byte, 4)
		for step = 1, 2 do
			local nib = (step == 1) and lo or hi
			if first then
				first = false
			else
				local rem = band(z4, 15)
				z4 = bxor(rshift(z4, 4), lshift(band(z3, 15), 28))
				z3 = bxor(rshift(z3, 4), lshift(band(z2, 15), 28))
				z2 = bxor(rshift(z2, 4), lshift(band(z1, 15), 28))
				z1 = bxor(rshift(z1, 4), lshift(LAST4[rem + 1], 16))
			end
			local t = T[nib]
			z1, z2, z3, z4 = bxor(z1, t[1]), bxor(z2, t[2]), bxor(z3, t[3]), bxor(z4, t[4])
		end
	end
	return z1, z2, z3, z4
end

-- GHASH over data already zero-padded to whole blocks, continuing from y.
local function ghash(T, data, y1, y2, y3, y4)
	local bxor = B().bxor
	for i = 1, #data, 16 do
		local a, b, c, d = words(data, i)
		y1, y2, y3, y4 = gcm_mult(T, bxor(y1, a), bxor(y2, b), bxor(y3, c), bxor(y4, d))
	end
	return y1, y2, y3, y4
end

local function zpad(s)
	local r = #s % 16
	return r == 0 and s or s .. string.rep("\0", 16 - r)
end

local function be64(n)
	-- Bit lengths here stay far below 2^53, so plain arithmetic is exact.
	local hi, lo = math.floor(n / 4294967296), n % 4294967296
	return wbytes(hi) .. wbytes(lo)
end

-- Lua 5.1's global; 5.2+ moved it (a dev machine's Lua).
local _unpack = unpack or table.unpack

local function xor_str(a, b)
	local bxor = B().bxor
	local out, n = {}, #a
	for i = 1, n, 4096 do
		local j = math.min(i + 4095, n)
		local pa, pb = {a:byte(i, j)}, {b:byte(i, j)}
		for k = 1, #pa do pa[k] = bxor(pa[k], pb[k]) end
		out[#out + 1] = string.char(_unpack(pa))
	end
	return table.concat(out)
end

-- Returns the keystream (for n data bytes), the tag mask E(K, J0) and H's table.
local function lua_gcm_setup(key, iv, n)
	local h = ecb(key, string.rep("\0", 16))
	local T = gcm_table(h)
	local j0
	if #iv == 12 then
		j0 = iv .. "\0\0\0\1"
	else
		local a, b, c, d = ghash(T, zpad(iv) .. be64(0) .. be64(#iv * 8), 0, 0, 0, 0)
		j0 = wbytes(a) .. wbytes(b) .. wbytes(c) .. wbytes(d)
	end
	-- inc32: only the last word counts, modulo 2^32.
	local prefix = j0:sub(1, 12)
	local _, _, _, c0 = words(j0, 1)
	local blocks = {j0}
	for i = 1, math.ceil(n / 16) do
		blocks[#blocks + 1] = prefix .. wbytes((c0 + i) % 4294967296)
	end
	local ks = ecb(key, table.concat(blocks))
	return ks:sub(17, 16 + n), ks:sub(1, 16), T
end

local function lua_gcm_tag(T, mask, ct, aad)
	local a, b, c, d = ghash(T, zpad(aad) .. zpad(ct) .. be64(#aad * 8) .. be64(#ct * 8), 0, 0, 0, 0)
	return xor_str(wbytes(a) .. wbytes(b) .. wbytes(c) .. wbytes(d), mask)
end

local function lua_gcm_encrypt(key, iv, plaintext, aad)
	aad = aad or ""
	local ks, mask, T = lua_gcm_setup(key, iv, #plaintext)
	local ct = xor_str(plaintext, ks)
	return ct, lua_gcm_tag(T, mask, ct, aad)
end

local function lua_gcm_decrypt(key, iv, ciphertext, tag, aad)
	aad = aad or ""
	local ks, mask, T = lua_gcm_setup(key, iv, #ciphertext)
	local want = lua_gcm_tag(T, mask, ciphertext, aad)
	-- Compare every byte, so the time taken does not say where it differed.
	local diff = #want == #tag and 0 or 1
	local bor, bxor = B().bor, B().bxor
	for i = 1, math.min(#want, #tag) do
		diff = bor(diff, bxor(want:byte(i), tag:byte(i)))
	end
	if diff ~= 0 then error("aes_gcm_decrypt: authentication tag verification failed") end
	return xor_str(ciphertext, ks)
end

-- Which GCM runs here: "native", "lua", or false (none that passes the vector).
-- Decided once, on first use. M._gcm_force pins it for tests.
M._gcm_force = nil
local _gcm_impl = nil
local function kat_passes(enc, dec)
	local key, iv, aad = M.hex_to_bin(KAT_KEY), M.hex_to_bin(KAT_IV), kat_aad()
	local ok, ct, tag = pcall(enc, key, iv, KAT_PT, aad)
	if not (ok and ct == M.hex_to_bin(KAT_CT) and tag == M.hex_to_bin(KAT_TAG)) then return false end
	local ok2, pt = pcall(dec, key, iv, ct, tag, aad)
	return ok2 and pt == KAT_PT
end
function M.gcm_impl()
	if M._gcm_force ~= nil then return M._gcm_force end
	if _gcm_impl ~= nil then return _gcm_impl end
	_gcm_impl = false
	if _ossl_ok then
		if kat_passes(native_gcm_encrypt, native_gcm_decrypt) then
			_gcm_impl = "native"
		elseif kat_passes(lua_gcm_encrypt, lua_gcm_decrypt) then
			_gcm_impl = "lua"
			if not OPENUF_TEST_MODE then
				io.stderr:write("crypto: this lua-openssl cannot authenticate GCM header data "
					.. "(older than 0.9.2); using AES-GCM built on its AES-ECB instead\n")
			end
		elseif not OPENUF_TEST_MODE then
			io.stderr:write("crypto: neither lua-openssl's GCM nor the ECB-based one reproduces "
				.. "the known-answer vector -- GCM disabled, adoption cannot complete\n")
		end
	end
	return _gcm_impl
end

-- AES-128-GCM encrypt
-- aad: optional binary string for authenticated additional data (the 40-byte
--      TNBU header per amd989/unifi-gateway; nil = no AAD)
-- Returns: ciphertext (binary string), auth_tag (16-byte binary string)
function M.aes_gcm_encrypt(key_hex, iv, plaintext, aad)
	local key = M.hex_to_bin(key_hex)
	local impl = M.gcm_impl()
	if impl == "native" then
		return native_gcm_encrypt(key, iv, plaintext, aad)
	elseif impl == "lua" then
		return lua_gcm_encrypt(key, iv, plaintext, aad)
	elseif _crypto_ok and _lcrypto.aead then
		local ctx = _lcrypto.aead("aes-128-gcm", key, iv, true)
		-- Feed AAD if the luacrypto binding exposes updateAAD (version-dependent)
		if aad and #aad > 0 and type(ctx.updateAAD) == "function" then
			ctx:updateAAD(aad)
		end
		local ct = ctx:update(plaintext)
		ct = ct .. ctx:final()
		local tag = ctx:getTag(16)
		return ct, tag
	end
	error("aes_gcm_encrypt: no GCM backend (install lua-openssl); use CBC instead")
end

-- AES-128-GCM decrypt
-- aad: optional binary string for AAD verification (must match what was used to encrypt)
-- Raises an error if authentication tag verification fails
function M.aes_gcm_decrypt(key_hex, iv, ciphertext, tag, aad)
	local key = M.hex_to_bin(key_hex)
	local impl = M.gcm_impl()
	if impl == "native" then
		return native_gcm_decrypt(key, iv, ciphertext, tag, aad)
	elseif impl == "lua" then
		return lua_gcm_decrypt(key, iv, ciphertext, tag, aad)
	elseif _crypto_ok and _lcrypto.aead then
		local ctx = _lcrypto.aead("aes-128-gcm", key, iv, false)
		if aad and #aad > 0 and type(ctx.updateAAD) == "function" then
			ctx:updateAAD(aad)
		end
		ctx:setTag(tag)
		local pt = ctx:update(ciphertext)
		pt = pt .. ctx:final()  -- final() verifies the tag; throws on mismatch
		return pt
	end
	error("aes_gcm_decrypt: no GCM backend (install lua-openssl)")
end

-- AES-256-GCM, for UniFi's encrypted remote syslog (remotelog.lua): a 32-byte
-- key (64 hex digits, the controller's syslog.remote.key), a 12-byte nonce and
-- the datagram header as additional data. lua-openssl only: luacrypto's AEAD
-- has no dependable AAD call, and a datagram sealed without its header as AAD
-- is one the controller's listener throws away.
-- Returns: ciphertext, 16-byte tag.
function M.aes256_gcm_encrypt(key_hex, iv, plaintext, aad)
	if not _ossl_ok then error("aes256_gcm_encrypt: needs lua-openssl") end
	local key = M.hex_to_bin(key_hex)
	if #key ~= 32 then error("aes256_gcm_encrypt: key must be 64 hex digits") end
	-- The same AAD defect as the inform's GCM (see M.gcm_impl): whichever
	-- way the AES-128 vector decided applies here, since it is one binding.
	if M.gcm_impl() == "lua" then return lua_gcm_encrypt(key, iv, plaintext, aad) end
	local C   = _ossl.cipher
	local ctx = C.get("aes-256-gcm"):encrypt_new()
	ctx:ctrl(C.EVP_CTRL_GCM_SET_IVLEN, #iv)
	ctx:init(key, iv)
	ctx:padding(false)
	if aad and #aad > 0 then ctx:update(aad, true) end
	local ct  = ctx:update(plaintext) .. ctx:final()
	local tag = ctx:ctrl(C.EVP_CTRL_GCM_GET_TAG, 16)
	return ct, tag
end

-- The other direction, for the tests and for anything that wants to read a
-- datagram back. Raises when the tag does not verify.
function M.aes256_gcm_decrypt(key_hex, iv, ciphertext, tag, aad)
	if not _ossl_ok then error("aes256_gcm_decrypt: needs lua-openssl") end
	local key = M.hex_to_bin(key_hex)
	if #key ~= 32 then error("aes256_gcm_decrypt: key must be 64 hex digits") end
	if M.gcm_impl() == "lua" then return lua_gcm_decrypt(key, iv, ciphertext, tag, aad) end
	local C   = _ossl.cipher
	local ctx = C.get("aes-256-gcm"):decrypt_new()
	ctx:ctrl(C.EVP_CTRL_GCM_SET_IVLEN, #iv)
	ctx:init(key, iv)
	ctx:padding(false)
	if aad and #aad > 0 then ctx:update(aad, true) end
	local pt = ctx:update(ciphertext)
	ctx:ctrl(C.EVP_CTRL_GCM_SET_TAG, tag)
	local final = ctx:final()
	if not final then error("aes256_gcm_decrypt: authentication tag verification failed") end
	return pt .. final
end

-- True when aes256_gcm_encrypt can run here: lua-openssl, and a libcrypto
-- that carries the cipher (every OpenWrt build of it does; asked, not assumed).
function M.gcm256_available()
	if not _ossl_ok then return false end
	local ok, c = pcall(_ossl.cipher.get, "aes-256-gcm")
	return ok and c ~= nil
end

-- Returns true if GCM is supported by the available backend
function M.gcm_available()
	if _ossl_ok then return M.gcm_impl() ~= false end
	return _crypto_ok and _lcrypto.aead ~= nil
end

return M
