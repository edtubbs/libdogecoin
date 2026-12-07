#!/usr/bin/env python3
# contrib/zk_carrier/scripts/validate_onchain_pairs.py
#
# Diagnostic for the libdogecoin ZK-carrier examples. Explorer data is not
# independently authenticated, and this script does not prove carrier linkage
# or transaction binding. A successful proof check is not a validated reveal.
#
# Usage:
#   pip install --user requests   # or use any HTTPS-capable env
#   npm install snarkjs           # provides $SNARKJS (default: ./node_modules/.bin/snarkjs)
#   python3 contrib/zk_carrier/scripts/validate_onchain_pairs.py
#
# Environment:
#   SNARKJS         path to snarkjs binary (default: snarkjs on PATH)
#   EXPLORER        base URL for raw-tx fetch  (default: api.blockchair.com/dogecoin)
#   VK_GROTH16      independently trusted Groth16 verification key
#   VK_PLONK        independently trusted PLONK verification key
#   ZKC_TRUSTED_CIRCUIT_ID  expected circuit identifier (decimal or 0x-prefixed)
#
# The pairs and expected commitment values are taken from the BIP examples.
# Missing or mismatched trusted keys do not count as successful verification.

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import urllib.request
from pathlib import Path

VK_G16    = os.environ.get("VK_GROTH16")
VK_PLNK   = os.environ.get("VK_PLONK")
TRUSTED_CIRCUIT_ID = os.environ.get("ZKC_TRUSTED_CIRCUIT_ID")
SNARKJS   = os.environ.get("SNARKJS") or shutil.which("snarkjs") or "snarkjs"
EXPLORER  = os.environ.get("EXPLORER", "https://api.blockchair.com/dogecoin")
WORK      = Path(os.environ.get("ZKC_VALIDATOR_WORKDIR", "/tmp/zkc_onchain_validator"))

TAG8 = b"ZKP1FULL"

# --------------------------------------------------------------------------
# TX parsing
# --------------------------------------------------------------------------
def dsha256(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()

def _rd_varint(b, o):
    n = b[o]; o += 1
    if n < 0xfd: return n, o
    if n == 0xfd: return struct.unpack_from("<H", b, o)[0], o + 2
    if n == 0xfe: return struct.unpack_from("<I", b, o)[0], o + 4
    return struct.unpack_from("<Q", b, o)[0], o + 8

def parse_tx(raw):
    o = 4  # version
    nin, o = _rd_varint(raw, o)
    vins = []
    for _ in range(nin):
        prev = raw[o:o+32][::-1].hex(); o += 32
        vout = struct.unpack_from("<I", raw, o)[0]; o += 4
        sl, o = _rd_varint(raw, o)
        ssig = raw[o:o+sl]; o += sl
        seq = struct.unpack_from("<I", raw, o)[0]; o += 4
        vins.append({"prev": prev, "vout": vout, "scriptSig": ssig, "seq": seq})
    nout, o = _rd_varint(raw, o)
    vouts = []
    for _ in range(nout):
        val = struct.unpack_from("<q", raw, o)[0]; o += 8
        pl, o = _rd_varint(raw, o)
        vouts.append({"value": val, "scriptPubKey": raw[o:o+pl]}); o += pl
    return {"vin": vins, "vout": vouts}

def script_pushes(s):
    """Yield bytes for each push opcode in s (OP_0 yields b'').
    Stops at first non-push opcode and returns the pushes seen so far."""
    o = 0
    out = []
    while o < len(s):
        op = s[o]; o += 1
        if op == 0x00:
            out.append(b"")
        elif 1 <= op <= 75:
            out.append(s[o:o+op]); o += op
        elif op == 0x4c:
            n = s[o]; o += 1; out.append(s[o:o+n]); o += n
        elif op == 0x4d:
            n = struct.unpack_from("<H", s, o)[0]; o += 2; out.append(s[o:o+n]); o += n
        elif op == 0x4e:
            n = struct.unpack_from("<I", s, o)[0]; o += 4; out.append(s[o:o+n]); o += n
        else:
            return out, o - 1
    return out, o

# --------------------------------------------------------------------------
# OP_RETURN "DZKC" + ZKP1 reassembly + ZKP1 wire decode
# --------------------------------------------------------------------------
def decode_op_return_commit(tx):
    for i, vo in enumerate(tx["vout"]):
        s = vo["scriptPubKey"]
        if not s or s[0] != 0x6a:
            continue
        pushes, _ = script_pushes(s[1:])
        for d in pushes:
            if len(d) == 37 and d[:4] == b"DZKC":
                return {"vout_idx": i, "tag": "DZKC",
                        "mode": d[4], "commit32": d[5:].hex()}
    return None

def reassemble_zkp1(tx_r):
    """Decode ZKP1FULL chunked-scriptSig carrier per src/zk_carrier/zk_commit.c.

    Per part: tag8('ZKP1FULL') || hdr8([0x01,part_idx,part_total,_,pk_hi,
    pk_lo,full_hi,full_lo]) || 3 chunk pushes (≤520 B each) || redeem.
    Caller may have multiple vins; we sort parts by part_idx.
    """
    parts = {}
    expected_total = None
    for v in tx_r["vin"]:
        s = v["scriptSig"]
        if not s:
            continue
        try:
            pushes, _ = script_pushes(s)
        except Exception:
            continue
        if len(pushes) < 2 + 3 + 1 or pushes[0] != TAG8:
            continue
        hdr = pushes[1]
        if len(hdr) != 8 or hdr[0] != 0x01:
            continue
        part_idx, part_total = hdr[1], hdr[2]
        chunks = pushes[2:2+3]
        part_data = b"".join(chunks)
        if expected_total is None:
            expected_total = part_total
        if part_total != expected_total or part_idx in parts:
            continue
        parts[part_idx] = part_data
    if expected_total is None:
        return None, None
    if any(i not in parts for i in range(expected_total)):
        return None, expected_total
    return b"".join(parts[i] for i in range(expected_total)), expected_total

def decode_zkp1(p):
    """Big-endian ZKP1 wire format (see src/zk_carrier/zk_carrier.c).

    Supports both v0 (no embedded vk) and v1 (vk-included) payloads.  v1 is
    distinguished by the version byte at offset 5 and adds a trailing
    ``VK_LEN4 || VK`` block after the proof.
    """
    if len(p) < 12 or p[:4] != b"ZKP1":
        return None
    mode, version = p[4], p[5]
    if version not in (0x00, 0x01):
        return None
    cid     = struct.unpack_from(">I", p,  6)[0]
    pub_len = struct.unpack_from(">H", p, 10)[0]
    o = 12
    if o + pub_len + 4 > len(p):
        return None
    pub = p[o:o+pub_len]; o += pub_len
    proof_len = struct.unpack_from(">I", p, o)[0]; o += 4
    if o + proof_len > len(p):
        return None
    proof = p[o:o+proof_len]; o += proof_len
    vk = b""
    vk_len = 0
    if version == 0x01:
        if o + 4 > len(p):
            return None
        vk_len = struct.unpack_from(">I", p, o)[0]; o += 4
        if o + vk_len > len(p):
            return None
        vk = p[o:o+vk_len]; o += vk_len
    if o != len(p):
        return None  # trailing bytes
    return {"mode": mode, "version": version, "reserved": version,
            "circuit_id": cid,
            "public_len": pub_len, "proof_len": proof_len,
            "vk_len": vk_len, "total": len(p),
            "public": pub, "proof": proof, "vk": vk}

# --------------------------------------------------------------------------
# Explorer fetch
# --------------------------------------------------------------------------
def fetch_raw_tx(txid):
    cache = WORK / f"{txid}.hex"
    if cache.exists():
        return cache.read_text().strip()
    url = f"{EXPLORER}/raw/transaction/{txid}"
    with urllib.request.urlopen(url, timeout=30) as r:
        body = r.read().decode()
    j = json.loads(body)
    # blockchair returns {"data":{"<txid>":{"raw_transaction":"<hex>", ...}}}
    if "data" in j and txid in j["data"] and "raw_transaction" in j["data"][txid]:
        hexstr = j["data"][txid]["raw_transaction"]
    else:
        # generic walk for other explorers
        def walk(x):
            if isinstance(x, dict):
                for k, v in x.items():
                    if isinstance(v, str) and len(v) > 200 and \
                       all(c in "0123456789abcdefABCDEF" for c in v):
                        yield v
                    yield from walk(v)
            elif isinstance(x, list):
                for v in x:
                    yield from walk(v)
        hexstr = next(iter(walk(j)), None)
    if not hexstr:
        raise RuntimeError(f"could not extract raw tx hex for {txid} from {url}")
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(hexstr)
    return hexstr

# --------------------------------------------------------------------------
# snarkjs verify
# --------------------------------------------------------------------------
def snarkjs_verify(system, vk_path, public_obj, proof_obj):
    if not Path(vk_path).is_file():
        return False, f"vk not found: {vk_path}"
    work = WORK / f"_v_{system}"
    work.mkdir(parents=True, exist_ok=True)
    (work / "verification_key.json").write_text(Path(vk_path).read_text())
    (work / "public.json").write_text(json.dumps(public_obj))
    (work / "proof.json").write_text(json.dumps(proof_obj))
    try:
        r = subprocess.run(
            [SNARKJS, system, "verify",
             "verification_key.json", "public.json", "proof.json"],
            cwd=work, capture_output=True, text=True, timeout=60)
    except FileNotFoundError:
        return False, f"snarkjs binary not found at {SNARKJS}"
    except subprocess.TimeoutExpired:
        return False, "snarkjs timed out"
    return r.returncode == 0, (r.stdout + r.stderr).strip()

# --------------------------------------------------------------------------
# Pair list (kept in-step with doc/spec/bip-zk-carrier-commitments.mediawiki)
# --------------------------------------------------------------------------
PAIRS = [
    {
        "tag": "A",  "system": "groth16",
        "tx_c": "9f7476f1d1f0ea2688bfe01df1eeef32e42752851cbda29a5c92084a2088ff7c",
        "tx_r": "d02fe88f26c69bceefa30f1fdf7b95d0516ee5404c67aca9d497bf0f62dfa269",
        "commit32": "52f9d0d13257707cd7217c66bcfc2a057b6b80086f51a6544662a1ab85ef3925",
        "mode": 0, "payload_len": 837,
        "vk_rotated_ok": True,   # vk in tree was rotated after Pair A; commitment-binding only
    },
    {
        "tag": "B",  "system": "groth16",
        "tx_c": "6d28abf41f7e21854923096006650b2289e5df35ce9b1f9a926f3153d8bfab3c",
        "tx_r": "02eee7ae0b4f2a6011a417872bdaaea956f7c356aba53f8b8d01fb4cf7755087",
        "commit32": "a2a0a0f2f273806763ff28a306316c7e557a90f161dc3f535cec88d2d8c56c57",
        "mode": 0, "payload_len": 840,
        "vk_rotated_ok": True,   # v0 reference; vk in tree rotated since this pair was published
    },
    {
        "tag": "P",  "system": "plonk",
        "tx_c": "fd48360fe39c11f769300cf4700482a1fbefe17df7a625fd571bdb869a809d36",
        "tx_r": "6308399a614a2163dad32d92e4fe3973f1897d28c4c6ca0c8ebf76a0b31f53d7",
        "commit32": "fb603dfdef91452a163f6497f0fa1da8f10c5b051552959eb036a363ddb48fce",
        "mode": 1, "payload_len": 2285,
        "vk_rotated_ok": True,   # v0 reference; vk in tree rotated since this pair was published
    },
    # v1 self-contained reveals (vk embedded on-chain) — fresh cascade run
    # 2026-05-03 against funded address DDMpdcTrWnZT38tRMebbYzCSAgLSnVMqvr.
    # These historical pairs carry a key that must match the trusted key.
    {
        "tag": "G1", "system": "groth16",
        "tx_c": "b70bc69f574b3044972d52a9a6eb33f00c2ed909b7346994aceec0c412e18354",
        "tx_r": "68e6d111e5a5071f206e7933954fc60d9247201963b8bb7443b87e55dbcf14d7",
        "commit32": "80e2858dc6e584db6bd2c035e8156b9807f8b983590c6efaae08a82d85729d1e",
        "mode": 0, "payload_len": 4144,
        "vk_rotated_ok": False,  # v1: vk embedded inline; verify must pass against the embedded vk
    },
    # v2 replay-resistant cascade — fresh run 2026-05-13 against funded
    # address DDMpdcTrWnZT38tRMebbYzCSAgLSnVMqvr.  Differs from v1 (G1/Q1)
    # in that each proof commits to `tx_binding == tx_base_sighash(TX_C)` as
    # its 3rd public input (witness_helper.py was invoked with
    # `--tx-binding-hex 00<31 bytes>` derived from `such tx_sighash32`
    # against the carrier-stripped TX_C), so lifting the (vk, proof) tuple
    # onto an unrelated funding tx can produce a tx_binding mismatch. The
    # scanner's diagnostic does not authenticate prevouts or carrier linkage.
    {
        "tag": "Q1", "system": "plonk",
        "tx_c": "d0a099692c91bd2d069afbfa1334ec348e07d86381f97bbd891ff4a4732b4edc",
        "tx_r": "0033342456d866cc66d9b3b647a7ac0cb7a55200138a54ff68b89683c47d82b5",
        "commit32": "52d47f210f4e185f11c4c28f71dc346b1b87a0ab5a69dcb84423e46239a34a5d",
        "mode": 1, "payload_len": 4336,
        "vk_rotated_ok": False,  # v1: vk embedded inline; verify must pass against the embedded vk
    },
    {
        "tag": "G2", "system": "groth16",
        "tx_c": "c7058e419eadfbc5127df9a7c4f731c9bf4df0742cabc04760bab1e109b537d8",
        "tx_r": "5288fb5cb31e377f738c2a1eb8097075e21a0390a61aa76e2f2c572b00d892ad",
        "commit32": "52e6242fcdc890ee08ef13191c9daf5de2bb7c9e01a137a9f963a7b0243e3bf3",
        "mode": 0, "payload_len": 4219,
        "vk_rotated_ok": False,  # v2: vk embedded inline; tx_binding-bound; verify against embedded vk
    },
    {
        "tag": "Q2", "system": "plonk",
        "tx_c": "af37e7b812b5d8779b31669b2979dd3c50f665b4cc70216083e0134f71077f60",
        "tx_r": "e963a3f3b41be04790caf4c12023c41754f552789a98d2fe4f2bd40ae7af0a42",
        "commit32": "b24f93f90d0ff132b4b1ea35dc3845daf258284b77e8ac1c382ac2135ec11867",
        "mode": 1, "payload_len": 4408,
        "vk_rotated_ok": False,  # v2: vk embedded inline; tx_binding-bound; verify against embedded vk
    },
]

# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def validate(p):
    print(f"\n=== Pair {p['tag']} ({p['system']}) ===")
    print(f"  TX_C={p['tx_c']}")
    print(f"  TX_R={p['tx_r']}")

    txc_hex = fetch_raw_tx(p["tx_c"])
    txr_hex = fetch_raw_tx(p["tx_r"])
    txc = parse_tx(bytes.fromhex(txc_hex))
    txr = parse_tx(bytes.fromhex(txr_hex))

    # 1) OP_RETURN commitment
    cm = decode_op_return_commit(txc)
    if not cm:
        return p["tag"], "FAIL", "no DZKC OP_RETURN found"
    print(f"  TX_C OP_RETURN: tag={cm['tag']} mode={cm['mode']} "
          f"commit32={cm['commit32']}")
    if cm["commit32"] != p["commit32"] or cm["mode"] != p["mode"]:
        return p["tag"], "FAIL", "OP_RETURN does not match BIP spec values"

    # 2) ZKP1 reassembly
    payload, parts = reassemble_zkp1(txr)
    if payload is None:
        return p["tag"], "FAIL", f"ZKP1 reassembly failed (parts={parts})"
    print(f"  TX_R reassembled: {parts} part(s)  payload_len={len(payload)} "
          f"(spec: {p['payload_len']})")
    if len(payload) != p["payload_len"]:
        return p["tag"], "FAIL", "payload length differs from spec"

    # 3) Commitment binding
    h = dsha256(payload).hex()
    print(f"  SHA256d(payload) = {h}")
    print(f"  TX_C commit32    = {cm['commit32']}  →  "
          f"{'MATCH' if h == cm['commit32'] else 'MISMATCH'}")
    if h != cm["commit32"]:
        return p["tag"], "FAIL", "SHA256d(payload) != on-chain commit32"

    # 4) ZKP1 header sanity
    z = decode_zkp1(payload)
    if not z or z["mode"] != p["mode"]:
        return p["tag"], "FAIL", "ZKP1 header decode failed"
    print(f"  ZKP1: magic=ZKP1 mode={z['mode']} version=0x{z['version']:02x} "
          f"circuit_id=0x{z['circuit_id']:08x} "
          f"public_len={z['public_len']} proof_len={z['proof_len']} "
          f"vk_len={z['vk_len']}")

    pub_j   = json.loads(z["public"].decode())
    proof_j = json.loads(z["proof"].decode())
    print(f"  embedded public.json   = {pub_j}")
    print(f"  embedded proof.protocol={proof_j.get('protocol')} "
          f"curve={proof_j.get('curve')} keys={sorted(proof_j.keys())}")
    if proof_j.get("protocol") != p["system"]:
        return p["tag"], "FAIL", "embedded proof.protocol mismatch"

    # 5) Verify only against the independently selected key and circuit.
    vk_path = VK_G16 if p["system"] == "groth16" else VK_PLNK
    if not vk_path or not TRUSTED_CIRCUIT_ID:
        return p["tag"], "NOT-VERIFIED", "trusted key and circuit ID are required"
    try:
        expected_circuit = int(TRUSTED_CIRCUIT_ID, 0)
    except ValueError:
        return p["tag"], "FAIL", "invalid trusted circuit ID"
    if z["circuit_id"] != expected_circuit:
        return p["tag"], "FAIL", "circuit ID does not match trusted policy"
    vk = Path(vk_path)
    try:
        trusted_vk = json.loads(vk.read_text())
    except (OSError, ValueError):
        return p["tag"], "FAIL", "cannot read trusted verification key"
    if z["vk_len"] > 0:
        try:
            vk_obj_embedded = json.loads(z["vk"].decode())
        except (UnicodeDecodeError, ValueError):
            return p["tag"], "FAIL", "embedded vk is not valid JSON"
        if vk_obj_embedded != trusted_vk:
            return p["tag"], "FAIL", "embedded key does not match trusted key"
    ok, log = snarkjs_verify(p["system"], vk, pub_j, proof_j)
    last = next((l for l in reversed(log.splitlines())
                 if "snarkJS" in l or "ERROR" in l), log.splitlines()[-1] if log else "")
    print(f"  snarkjs {p['system']} verify (vk={vk.name}): "
          f"{'OK' if ok else 'FAILED'}  | {last}")
    if ok:
        return p["tag"], "PASS-PROOF", "proof verified under selected key; chain and carrier linkage not authenticated"
    return p["tag"], "FAIL", f"snarkjs rejected the on-chain proof: {last}"

def main():
    print(f"snarkjs   : {SNARKJS}")
    print(f"explorer  : {EXPLORER}")
    print(f"vk groth16: {VK_G16}")
    print(f"vk plonk  : {VK_PLNK}")
    WORK.mkdir(parents=True, exist_ok=True)
    results = [validate(p) for p in PAIRS]
    print("\n========= PROOF DIAGNOSTIC SUMMARY (NOT REVEAL VALIDATION) =========")
    for tag, status, note in results:
        print(f"  Pair {tag}: {status:18s} ({note})")
    hard_fail = any(s != "PASS-PROOF" for _, s, _ in results)
    sys.exit(1 if hard_fail else 0)

if __name__ == "__main__":
    main()
