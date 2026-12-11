#!/usr/bin/env python3
"""3ds-decrypt-cia.py KEYS IN.cia OUT.{cia,cxi} — decrypt a legit 3DS CIA for Azahar.

Azahar refuses encrypted content (TMD content flag Encrypted, NCCH without NoCrypto) whatever keys it has.
This strips both layers: the AES-CBC title-key layer of each content, then the AES-CTR NCCH layer of the
ExHeader, ExeFS and RomFS; it sets NoCrypto and rewrites the TMD hashes. KEYS = aes_keys.txt (Azahar format);
seed crypto (9.6+ titles) reads seeddb.bin next to it.
OUT.cia = the whole CIA (Azahar installs it and stops: updates, DLC); OUT.cxi = content 0 only, which Azahar
boots straight (a game for a frontend). Layouts: 3dbrew (CIA, Ticket, Title metadata, NCCH, AES key scrambler).
"""
import hashlib
import os
import struct
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

M128 = (1 << 128) - 1
SIG_DATA = {0x10000: 0x240, 0x10001: 0x140, 0x10002: 0x80, 0x10003: 0x240, 0x10004: 0x140, 0x10005: 0x80}
SECONDARY = {0x00: "slot0x2CKeyX", 0x01: "slot0x25KeyX", 0x0A: "slot0x18KeyX", 0x0B: "slot0x1BKeyX"}


def load_keys(path):
    keys = {}
    for line in open(path):
        line = line.strip()
        if "=" in line and not line.startswith(("#", ":")):
            k, v = line.split("=", 1)
            keys[k.strip()] = int(v.strip(), 16)
    seeds = os.path.join(os.path.dirname(path), "seeddb.bin")
    if os.path.exists(seeds):
        db = open(seeds, "rb").read()
        for i in range(struct.unpack_from("<I", db, 0)[0]):
            tid, seed = struct.unpack_from("<Q16s", db, 16 + 32 * i)
            keys[f"seed{tid:016x}"] = seed
    return keys


def rol(x, n):
    return ((x << n) | (x >> (128 - n))) & M128


def normal_key(keys, keyx, keyy):
    return rol(((rol(keyx, 2) ^ keyy) + keys["generatorConstant"]) & M128, 87).to_bytes(16, "big")


def cbc(key, iv, data):
    d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return d.update(data) + d.finalize()


def ctr(key, counter, data):
    d = Cipher(algorithms.AES(key), modes.CTR(counter)).decryptor()
    return d.update(data) + d.finalize()


def ctr_add(counter, blocks):
    return ((int.from_bytes(counter, "big") + blocks) & M128).to_bytes(16, "big")


def align64(x):
    return (x + 63) & ~63


def sig_data(buf, off):
    return off + SIG_DATA[struct.unpack_from(">I", buf, off)[0]]


def decrypt_ncch(keys, buf, name):
    if buf[0x100:0x104] != b"NCCH":
        print(f"{name}: not an NCCH, left as is")
        return
    flags = buf[0x188:0x190]
    if flags[7] & 0x04:
        print(f"{name}: NCCH already NoCrypto")
        return
    if flags[7] & 0x01:
        sys.exit(f"{name}: NCCH flags {flags.hex()}: fixed key, not handled")
    keyy = bytes(buf[0:16])
    primary = normal_key(keys, keys["slot0x2CKeyX"], int.from_bytes(keyy, "big"))
    if flags[7] & 0x20:  # 9.6 seed crypto: the secondary KeyY is hashed with the title's seed
        program_id = bytes(buf[0x118:0x120])
        seed = keys.get(f"seed{int.from_bytes(program_id, 'little'):016x}")
        if seed is None:
            sys.exit(f"{name}: seed crypto, title not in seeddb.bin")
        if hashlib.sha256(seed + program_id).digest()[:4] != bytes(buf[0x114:0x118]):
            sys.exit(f"{name}: seeddb.bin seed does not match the NCCH check")
        keyy = hashlib.sha256(keyy + seed).digest()[:16]
    secondary = normal_key(keys, keys[SECONDARY[flags[3]]], int.from_bytes(keyy, "big"))
    mu = 0x200 << flags[6]
    version = struct.unpack_from("<H", buf, 0x112)[0]
    pid = bytes(buf[0x108:0x110])
    exh_size, = struct.unpack_from("<I", buf, 0x180)
    exefs_off, exefs_size = (x * mu for x in struct.unpack_from("<II", buf, 0x1A0))
    romfs_off, romfs_size = (x * mu for x in struct.unpack_from("<II", buf, 0x1B0))

    def counter(kind, off):
        if version in (0, 2):
            return pid[::-1] + bytes([kind]) + bytes(7)
        if version == 1:
            return pid + bytes(4) + struct.pack(">I", off)
        sys.exit(f"{name}: NCCH version {version} not handled")

    if exh_size:
        buf[0x200:0xA00] = ctr(primary, counter(1, 0x200), bytes(buf[0x200:0xA00]))
    if exefs_size:
        base = counter(2, exefs_off)
        cipher = bytes(buf[exefs_off:exefs_off + exefs_size])
        buf[exefs_off:exefs_off + exefs_size] = ctr(primary, base, cipher)
        if secondary != primary:
            for i in range(10):
                fname, foff, fsize = struct.unpack_from("<8sII", buf, exefs_off + i * 16)
                fname = fname.rstrip(b"\0")
                if not fsize or fname in (b"icon", b"banner"):
                    continue
                start, length = 0x200 + foff, (fsize + 15) & ~15
                buf[exefs_off + start:exefs_off + start + length] = ctr(
                    secondary, ctr_add(base, start // 16), cipher[start:start + length])
    if romfs_size:
        buf[romfs_off:romfs_off + romfs_size] = ctr(
            secondary, counter(3, romfs_off), bytes(buf[romfs_off:romfs_off + romfs_size]))
    buf[0x188 + 3] = 0
    buf[0x188 + 7] = (buf[0x188 + 7] & ~0x20) | 0x04
    exefs_first = bytes(buf[exefs_off:exefs_off + 8]).rstrip(b"\0") if exefs_size else b"-"
    romfs_magic = bytes(buf[romfs_off:romfs_off + 4]) if romfs_size else b"-"
    print(f"{name}: NCCH v{version} method {flags[3]:#x} exefs[0]={exefs_first!r} romfs={romfs_magic!r}")


def main(keys_path, src, dst):
    keys = load_keys(keys_path)
    cia = bytearray(open(src, "rb").read())
    hdr_size, _, _, cert_size, tik_size, tmd_size, meta_size, content_size = struct.unpack_from("<IHHIIIIQ", cia, 0)
    tik = align64(hdr_size) + align64(cert_size)
    tmd = tik + align64(tik_size)
    content = tmd + align64(tmd_size)

    t = sig_data(cia, tik)
    title_id = bytes(cia[t + 0x9C:t + 0xA4])
    common = normal_key(keys, keys["slot0x3DKeyX"], keys[f"common{cia[t + 0xB1]}"])
    title_key = cbc(common, title_id + bytes(8), bytes(cia[t + 0x7F:t + 0x8F]))

    h = sig_data(cia, tmd)
    count, = struct.unpack_from(">H", cia, h + 0x9E)
    info = h + 0xC4
    chunks = info + 0x900
    off = content
    cxi = None
    for i in range(count):
        rec = chunks + i * 0x30
        cid, index, ctype, size = struct.unpack_from(">IHHQ", cia, rec)
        if not cia[0x20 + (index >> 3)] & (0x80 >> (index & 7)):
            continue
        data = bytearray(cia[off:off + size])
        if ctype & 1:
            data = bytearray(cbc(title_key, struct.pack(">H", index) + bytes(14), bytes(data)))
        decrypt_ncch(keys, data, f"content {index} ({cid:08x})")
        if index == 0:
            cxi = data
        cia[off:off + size] = data
        struct.pack_into(">H", cia, rec + 6, ctype & ~1)
        cia[rec + 0x10:rec + 0x30] = hashlib.sha256(data).digest()
        off += size
    if off != content + content_size:
        sys.exit(f"content section mismatch: walked to {off:#x}, header says {content + content_size:#x}")
    for i in range(64):
        rec = info + i * 0x24
        first, n = struct.unpack_from(">HH", cia, rec)
        if n:
            cia[rec + 4:rec + 0x24] = hashlib.sha256(cia[chunks + first * 0x30:chunks + (first + n) * 0x30]).digest()
    cia[h + 0xA4:h + 0xC4] = hashlib.sha256(cia[info:info + 0x900]).digest()
    if dst.endswith(".cxi"):
        if cxi is None:
            sys.exit("no content 0 in this CIA: nothing to boot, write a .cia")
        cia = cxi
    open(dst, "wb").write(cia)
    print(f"{dst}: title {title_id.hex()}, {count} contents")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    main(*sys.argv[1:])
