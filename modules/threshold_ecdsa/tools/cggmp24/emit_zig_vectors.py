#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Emit the Zig KAT file for the cggmp24 layer from the committed P0 fixtures.

Reads fixtures/{encoding,proofs,protocols}.json and fixtures/full/{keygen,presign,sign}.json
(all committed, all produced by the oracle in this directory) and writes
../../src/cggmp24/testdata/vectors.json: the same values under short, stable key
names, every point SEC1-compressed, every integer as the fixtures' signed hex.
Deterministic (sorted keys, no timestamps): rerunning it on unchanged fixtures
gives a byte-identical file.

    python3 -I emit_zig_vectors.py            # from this directory

Also writes ../../src/cggmp24/testdata/protocols.json (P3): the keygen, presign and sign
transcripts, one party's view of the aux-info run (needs the gitignored
fixtures/full/aux_info.json, regenerated deterministically by the oracle), the primes and the
aux-info summary.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")
OUT = os.path.join(HERE, "..", "..", "src", "cggmp24", "testdata", "vectors.json")


def load(name):
    with open(os.path.join(FIX, name)) as f:
        return json.load(f)


def compress(sec1_hex):
    """Uncompressed (04||x||y) or compressed SEC1 hex -> compressed hex."""
    b = bytes.fromhex(sec1_hex)
    if b[0] in (2, 3) and len(b) == 33:
        return sec1_hex
    if len(b) == 1 and b[0] == 0:
        return "00" * 33
    assert b[0] == 4 and len(b) == 65, sec1_hex
    x, y = b[1:33], b[33:]
    return ("03" if y[-1] & 1 else "02") + x.hex()


def pt(v):
    """A crate serde point {"curve","point"} -> compressed hex."""
    return compress(v["point"])


def sc(v):
    """A crate serde scalar {"curve","scalar"} -> 32-byte hex."""
    return v["scalar"]


def it(v):
    """A crate serde Integer {"radix":16,"value"} -> signed hex (fixtures' convention)."""
    assert v["radix"] == 16
    s = v["value"].lower()
    neg = s.startswith("-")
    mag = s[1:] if neg else s
    mag = mag.lstrip("0") or "0"
    if len(mag) % 2:
        mag = "0" + mag
    return ("-" if neg else "") + mag


def norm_hex(s):
    neg = s.startswith("-")
    mag = (s[1:] if neg else s).lstrip("0") or "0"
    if len(mag) % 2:
        mag = "0" + mag
    return ("-" if neg else "") + mag


def proofs_section(p):
    out = {}
    a = p["pi_aff_g"]
    out["aff_g"] = {
        "shared_state_encoding": a["shared_state_encoding"],
        "aux": {"hat_n": a["aux"]["hat_N (party 1)"], "s": a["aux"]["s"], "t": a["aux"]["t"]},
        "public": {
            "c": a["public"]["C = K_j"], "d": a["public"]["D"], "n_i": a["public"]["N_i (key_i, prover)"],
            "n_j": a["public"]["N_j (key_j, verifier)"], "x": a["public"]["X"], "y": a["public"]["Y = F"],
        },
        "witness": {
            "nonce": a["witness"]["nonce = s (mod N_j)"], "nonce_y": a["witness"]["nonce_y = r (mod N_i)"],
            "x": a["witness"]["x = gamma_pm"], "y": a["witness"]["y = -beta"],
        },
        "private_commitment": a["private_commitment"],
        "commitment": a["commitment"],
        "challenge": a["challenge"],
        "proof": a["proof_z"],
    }
    e = p["pi_elog"]
    out["elog"] = {
        "shared_state_encoding": e["shared_state_encoding"],
        "public": {
            "l": e["public"]["L = B1 = b*G"], "m": e["public"]["M = B2 = b*Y + gamma*G"],
            "x": e["public"]["X = Y"], "y": e["public"]["Y = Gamma = gamma*h"], "h": e["public"]["h"],
        },
        "witness": {"lambda": e["witness"]["lambda = b"], "y": e["witness"]["y = gamma"]},
        "private_commitment": e["private_commitment"],
        "commitment": e["commitment"],
        "challenge": e["challenge"],
        "proof": e["proof_z"],
    }
    n = p["pi_enc"]
    out["enc"] = {
        "shared_state_encoding": n["shared_state_encoding"],
        "aux": {"hat_n": n["aux"]["hat_N (party 1)"], "s": n["aux"]["s"], "t": n["aux"]["t"]},
        "public": {"k": n["public"]["K"], "n0": n["public"]["N0"]},
        "witness": {"k": n["witness"]["k_pm"], "rho": n["witness"]["rho"]},
        "private_commitment": n["private_commitment"],
        "commitment": n["commitment"],
        "challenge": n["challenge"],
        "proof": n["proof_z"],
    }
    g = p["pi_enc_elg"]
    out["enc_elg"] = {
        "shared_state_encoding": g["shared_state_encoding"],
        "aux": {"hat_n": g["aux"]["hat_N (party 1)"], "s": g["aux"]["s"], "t": g["aux"]["t"]},
        # crate Data { key: N0, ciphertext: K, a: Y, b: A1, x: A2 }
        "public": {"n0": g["public"]["N0"], "k": g["public"]["K"], "a": g["public"]["Y"],
                   "b": g["public"]["A1"], "x": g["public"]["A2"]},
        # crate PrivateData { plaintext: k_pm, nonce: rho, b: a }
        "witness": {"k": g["witness"]["k_pm"], "rho": g["witness"]["rho"], "b": g["witness"]["a"]},
        "private_commitment": g["private_commitment"],
        "commitment": g["commitment"],
        "challenge": g["challenge"],
        "proof": g["proof_z"],
    }
    f = p["pi_fac"]
    out["fac"] = {
        "shared_state_encoding": f["shared_state_encoding"],
        "aux": {"hat_n": f["aux"]["hat_N (party 1)"], "s": f["aux"]["s"], "t": f["aux"]["t"]},
        "public": {"n": f["public"]["N"], "n_root": f["public"]["sqrt_N (floor)"]},
        "witness": f["witness"],
        "private_commitment": f["private_commitment"],
        "commitment": f["commitment"],
        "challenge": f["challenge"],
        "proof": f["proof_z"],
    }
    m = p["pi_mod"]
    out["mod"] = {
        "shared_state_encoding": m["shared_state_encoding"],
        "public": {"n": m["public"]["N"]},
        "witness": m["witness"],
        "commitment": m["commitment"],
        "challenge_first_4_ys": m["challenge_first_4_ys"],
        "challenge_ys_sha256": m["challenge_ys_sha256_of_concat_magnitudes"],
        "points": [{"x": q["x"], "a": q["a"], "b": q["b"], "z": q["z"]} for q in m["proof_points"]],
    }
    r = p["pi_prm"]
    out["prm"] = {
        "shared_state_encoding": r["shared_state_encoding"],
        "public": {"hat_n": r["public"]["hat_N"], "s": r["public"]["s"], "t": r["public"]["t"]},
        "challenge_bits": r["challenge_bits"],
        "commitment": r["commitment_A"],
        "proof": r["proof_z"],
    }
    s = p["pi_sch"]
    out["sch"] = {
        "challenge_preimage_encoding": s["challenge_preimage_encoding"],
        "public": {"x": s["public"]["X"]},
        "witness": s["witness"],
        "private_commitment": s["private_commitment"],
        "commitment": {"a": s["commitment"]["A"]},
        "challenge": s["challenge"],
        "proof": s["proof_z"],
    }
    return out


def rp(prot, k):
    r = prot["aux_info"]["ring_pedersen"][k]
    return {"hat_n": r["hat_N"], "s": r["s"], "t": r["t"]}


def signing_transcript(prot, full, label):
    """The signing proofs of one presign/sign transcript, with the statement each one
    proves, as the harness's check_signing_transcript re-verifies them."""
    signers = full["signers_keygen_indices"] if "signers_keygen_indices" in full else prot[label]["signers_keygen_indices"]
    sid = full["execution_id"]
    ns = prot["aux_info"]["N"]
    log = full["transcript"]
    r1a = {}
    gammas = {}
    for m in log:
        if "Round1a" in m["msg"]:
            r1a[m["from"]] = m["msg"]["Round1a"]
        if "Round2" in m["msg"]:
            gammas[m["from"]] = m["msg"]["Round2"]["Gamma"]
    out = []
    for m in log:
        j = m["from"]
        c = r1a[j]
        kj = signers[j]
        if "Round1b" in m["msg"]:
            i = m["to"]
            ki = signers[i]
            for num, ct, b, x, key in [(0, "K", "A1", "A2", "psi0"), (1, "G", "B1", "B2", "psi1")]:
                pr = m["msg"]["Round1b"][key]
                out.append({
                    "kind": "enc_elg", "label": label, "sid": sid, "prover": j, "flag": num,
                    "aux": rp(prot, ki),
                    "public": {"n0": ns[kj], "k": it(c[ct]), "a": pt(c["Y"]), "b": pt(c[b]), "x": pt(c[x])},
                    "commitment": {"s": it(pr["commitment"]["s"]), "t": it(pr["commitment"]["t"]),
                                   "d": it(pr["commitment"]["d"]), "y": pt(pr["commitment"]["y"]),
                                   "z": pt(pr["commitment"]["z"])},
                    "proof": {"z1": it(pr["proof"]["z1"]), "z2": it(pr["proof"]["z2"]),
                              "z3": it(pr["proof"]["z3"]), "w": sc(pr["proof"]["w"])},
                })
        if "Round2" in m["msg"]:
            r2 = m["msg"]["Round2"]
            i = m["to"]
            ki = signers[i]
            g = "02" + "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
            tl = r2["tilde_psi"]
            out.append({
                "kind": "elog", "label": label, "sid": sid, "prover": j, "flag": 0,
                "public": {"l": pt(c["B1"]), "m": pt(c["B2"]), "x": pt(c["Y"]), "y": pt(r2["Gamma"]), "h": g},
                "commitment": {"a": pt(tl["commitment"]["a"]), "n": pt(tl["commitment"]["n"]),
                               "b": pt(tl["commitment"]["b"])},
                "proof": {"z": sc(tl["proof"]["z"]), "u": sc(tl["proof"]["u"])},
            })
            ps = r2["psi_j"]
            cm = ps["commitment"]
            pf = ps["proof"]
            out.append({
                "kind": "aff_g", "label": label, "sid": sid, "prover": j, "flag": 0,
                "aux": rp(prot, ki),
                # crate Data { key_j: N_i (receiver), key_i: N_j (sender), c: K_i, d: D, y: F, x: Gamma_j }
                "public": {"n_j": ns[ki], "n_i": ns[kj], "c": it(r1a[i]["K"]), "d": it(r2["D"]),
                           "y": it(r2["F"]), "x": pt(r2["Gamma"])},
                "commitment": {"a": it(cm["a"]), "b_x": pt(cm["b_x"]), "b_y": it(cm["b_y"]), "e": it(cm["e"]),
                               "s": it(cm["s"]), "f": it(cm["f"]), "t": it(cm["t"])},
                "proof": {"z1": it(pf["z1"]), "z2": it(pf["z2"]), "z3": it(pf["z3"]), "z4": it(pf["z4"]),
                          "w": it(pf["w"]), "w_y": it(pf["w_y"])},
            })
        if "Round3" in m["msg"] and "psi_prime" in m["msg"]["Round3"]:
            r3 = m["msg"]["Round3"]
            # Gamma = sum of all signers' Gamma_j: computed in Zig from the listed Gamma_j.
            pp = r3["psi_prime"]
            out.append({
                "kind": "elog", "label": label, "sid": sid, "prover": j, "flag": 1,
                "gammas": [pt(gammas[k]) for k in sorted(gammas)],
                "public": {"l": pt(c["A1"]), "m": pt(c["A2"]), "x": pt(c["Y"]), "y": pt(r3["Delta"])},
                "commitment": {"a": pt(pp["commitment"]["a"]), "n": pt(pp["commitment"]["n"]),
                               "b": pt(pp["commitment"]["b"])},
                "proof": {"z": sc(pp["proof"]["z"]), "u": sc(pp["proof"]["u"])},
            })
    return out


def keygen_transcript(kg):
    sid = kg["execution_id"]
    rid = kg["rid_xor"]
    commits = {}
    for m in kg["transcript"]:
        if "Round2Broad" in m["msg"]:
            commits[m["from"]] = pt(m["msg"]["Round2Broad"]["sch_commit"])
    out = []
    for m in kg["transcript"]:
        if "Round3" in m["msg"]:
            j = m["from"]
            out.append({
                "kind": "sch", "label": "keygen", "sid": sid, "prover": j, "rid": rid,
                "public": {"x": compress(kg["public_shares"][j])},
                "commitment": {"a": commits[j]},
                "proof": {"z": sc(m["msg"]["Round3"]["sch_proof"])},
            })
    return out


def main():
    enc = load("encoding.json")
    proofs = load("proofs.json")
    prot = load("protocols.json")
    full = {k: load(os.path.join("full", k + ".json")) for k in ("keygen", "presign", "sign")}

    vec = {
        "what": "generated by tools/cggmp24/emit_zig_vectors.py from tools/cggmp24/fixtures (cggmp24 0.7.0 oracle); do not edit",
        "q": enc["curve_order_q"],
        "encoding": {
            "cases": [{"name": c["name"], "encoding": c["encoding"], "sha256": c["sha256"]} for c in enc["udigest_cases"]],
            "prg": [{"seed_encoding": x["seed_encoding"], "counter": x["block_preimage_counter"],
                     "block_preimage_encoding": x["block_preimage_encoding"], "output_100_bytes": x["output_100_bytes"]}
                    for x in enc["prg"]],
            "hash_to_scalar": [{"rng_first_48_bytes": x["rng_first_48_bytes"], "scalar": x["scalar"]}
                               for x in enc["hash_to_scalar"]],
            "sampling": enc["sampling"],
            "data_to_sign": enc["data_to_sign"],
        },
        "proofs": proofs_section(proofs["proofs"]),
        "transcripts": keygen_transcript(full["keygen"])
        + signing_transcript(prot, full["presign"], "presign")
        + signing_transcript(prot, full["sign"], "sign"),
    }
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w") as f:
        json.dump(vec, f, sort_keys=True, separators=(",", ":"))
        f.write("\n")
    kinds = {}
    for t in vec["transcripts"]:
        kinds[t["kind"]] = kinds.get(t["kind"], 0) + 1
    print(f"wrote {os.path.relpath(OUT, HERE)}: {os.path.getsize(OUT)} bytes, transcript proofs {kinds}", file=sys.stderr)


# ---------------------------------------------------------------------------------------------
# P3: protocol transcripts for the Zig party tests (testdata/protocols.json)
#
# Integers here are signed BASE64 of the big-endian magnitude ("-" prefix when negative):
# 4/3 of the raw size instead of hex's 2x, which keeps the aux-info view under budget.

import base64

OUT_P3 = os.path.join(HERE, "..", "..", "src", "cggmp24", "testdata", "protocols.json")
AUX_VIEW_PARTY = 1


def b64(hex_signed):
    neg = hex_signed.startswith("-")
    mag = norm_hex(hex_signed[1:] if neg else hex_signed)
    return ("-" if neg else "") + base64.b64encode(bytes.fromhex(mag)).decode()


def bi(v):
    """crate serde Integer -> signed base64."""
    return b64(it(v))


def byts(v):
    """crate serde byte array (list of ints) or hex string -> hex."""
    if isinstance(v, list):
        return bytes(v).hex()
    return v


def enc_elg_proof(pr):
    c, z = pr["commitment"], pr["proof"]
    return {"commitment": {"s": bi(c["s"]), "t": bi(c["t"]), "d": bi(c["d"]), "y": pt(c["y"]), "z": pt(c["z"])},
            "proof": {"z1": bi(z["z1"]), "z2": bi(z["z2"]), "z3": bi(z["z3"]), "w": sc(z["w"])}}


def elog_proof(pr):
    c, z = pr["commitment"], pr["proof"]
    return {"commitment": {"a": pt(c["a"]), "n": pt(c["n"]), "b": pt(c["b"])}, "proof": {"z": sc(z["z"]), "u": sc(z["u"])}}


def aff_proof(pr):
    c, z = pr["commitment"], pr["proof"]
    out = {"commitment": {k: bi(c[k]) for k in ("a", "b_y", "e", "s", "f", "t")},
           "proof": {k: bi(z[k]) for k in ("z1", "z2", "z3", "z4", "w", "w_y")}}
    out["commitment"]["b_x"] = pt(c["b_x"])
    return out


def mod_proof(pr):
    return {"w": bi(pr["commitment"]["w"]),
            "points": [{"x": bi(q["x"]), "a": q["a"], "b": q["b"], "z": bi(q["z"])} for q in pr["proof"]["points"]]}


def fac_proof(pr):
    c, z = pr["commitment"], pr["proof"]
    return {"commitment": {k: bi(c[k]) for k in ("p", "q", "a", "b", "t")},
            "proof": {k: bi(z[k]) for k in ("z1", "z2", "w1", "w2", "v")}}


def p3_keygen(kg):
    log = kg["transcript"]
    n = kg["n"]
    out = {"sid": kg["execution_id"], "n": n, "t": kg["t"], "rid": kg["rid_xor"],
           "round1": [None] * n, "echo": [None] * n, "round2": [None] * n, "round3": [None] * n, "uni": []}
    for m in log:
        k, v = next(iter(m["msg"].items()))
        j = m["from"]
        if k == "Round1":
            out["round1"][j] = byts(v["commitment"])
        elif k == "ReliabilityCheck":
            out["echo"][j] = byts(v)
        elif k == "Round2Broad":
            out["round2"][j] = {"rid": byts(v["rid"]), "f": [pt(x) for x in v["F"]], "sch_commit": pt(v["sch_commit"]),
                                "decommit": byts(v["decommit"])}
            if "chain_code" in v:  # hd-wallet build only: hex or null
                out["round2"][j]["chain_code"] = v["chain_code"]
        elif k == "Round2Uni":
            out["uni"].append({"from": j, "to": m["to"], "sigma": sc(v["sigma"])})
        elif k == "Round3":
            out["round3"][j] = sc(v["sch_proof"])
        else:
            raise ValueError(k)
    out["outputs"] = [{"i": o["i"], "x": o["x"], "shared_public_key": compress(o["shared_public_key"]),
                       "public_shares": [compress(x) for x in o["public_shares"]],
                       "min_signers": o["vss_setup"]["min_signers"]} for o in kg["outputs_secret_test_shares"]]
    for o, src in zip(out["outputs"], kg["outputs_secret_test_shares"]):
        if "chain_code" in src:  # hd-wallet build, hd on
            o["chain_code"] = src["chain_code"]
    return out


def p3_aux_view(aux, party):
    """Everything party `party` receives in the aux-info run, plus its own public round-2
    fields (its own Πprm is left out) and the remaining parties' Πfac proofs."""
    log = aux["transcript"]
    n = len(aux["outputs"])
    out = {"sid": aux["execution_id"], "n": n, "party": party, "rho": aux["rho_xor"],
           "round1": [None] * n, "echo": [None] * n, "round2": [None] * n, "round3": [None] * n, "other_fac": []}
    for m in log:
        k, v = next(iter(m["msg"].items()))
        j = m["from"]
        if k == "Round1":
            out["round1"][j] = byts(v["commitment"])
        elif k == "ReliabilityCheck":
            out["echo"][j] = byts(v)
        elif k == "Round2":
            r = {"N": bi(v["N"]), "hat_N": bi(v["hat_N"]), "s": bi(v["s"]), "t": bi(v["t"]),
                 "rho_bytes": byts(v["rho_bytes"]), "decommit": byts(v["decommit"])}
            if j != party:
                r["params_proof"] = {"commitment": [bi(x) for x in v["params_proof"]["commitment"]],
                                     "zs": [bi(x) for x in v["params_proof"]["zs"]]}
            out["round2"][j] = r
        elif k == "Round3":
            if m["to"] == party:
                out["round3"][j] = {"mod_proof": mod_proof(v["mod_proof"]), "fac_proof": fac_proof(v["fac_proof"])}
            else:
                out["other_fac"].append({"from": j, "to": m["to"], "fac_proof": fac_proof(v["fac_proof"])})
        else:
            raise ValueError(k)
    o = aux["outputs"][party]
    out["output"] = {"N": [bi(x) for x in o["N"]],
                     "pedersen": [{"hat_N": bi(q["hat_N"]), "s": bi(q["s"]), "t": bi(q["t"])} for q in o["pedersen_params"]]}
    return out


def p3_signing(full, prot_part):
    log = full["transcript"]
    t = len(full["signers_keygen_indices"])
    out = {"sid": full["execution_id"], "signers": full["signers_keygen_indices"],
           "data_to_sign": full["data_to_sign_scalar"],
           "round1a": [None] * t, "round1b": [], "echo": [None] * t, "round2": [], "round3": [None] * t,
           "round4": [None] * t}
    for m in log:
        k, v = next(iter(m["msg"].items()))
        j = m["from"]
        if k == "Round1a":
            out["round1a"][j] = {"K": bi(v["K"]), "G": bi(v["G"]), **{x: pt(v[x]) for x in ("Y", "A1", "A2", "B1", "B2")}}
        elif k == "Round1b":
            out["round1b"].append({"from": j, "to": m["to"], "psi0": enc_elg_proof(v["psi0"]), "psi1": enc_elg_proof(v["psi1"])})
        elif k == "ReliabilityCheck":
            out["echo"][j] = byts(v)
        elif k == "Round2":
            out["round2"].append({"from": j, "to": m["to"], "Gamma": pt(v["Gamma"]),
                                  **{x: bi(v[x]) for x in ("D", "F", "hat_D", "hat_F")},
                                  "tilde_psi": elog_proof(v["tilde_psi"]), "psi_j": aff_proof(v["psi_j"]),
                                  "hat_psi_j": aff_proof(v["hat_psi_j"])})
        elif k == "Round3":
            out["round3"][j] = {"delta": sc(v["delta"]), "S": pt(v["S"]), "Delta": pt(v["Delta"]),
                                "psi_prime": elog_proof(v["psi_prime"])}
        elif k == "Round4":
            out["round4"][j] = sc(v["partial_sig"]["sigma"])
        else:
            raise ValueError(k)
    if all(x is None for x in out["round4"]):
        del out["round4"]
    if "presignature_public_data_serde" in full:
        pd = full["presignature_public_data_serde"]
        out["public_data"] = {"Gamma": pt(pd["Gamma"]),
                              "commitments": [{"tilde_Delta": pt(c["tilde_Delta"]), "tilde_S": pt(c["tilde_S"])} for c in pd["commitments"]]}
        out["partial_signatures"] = full["partial_signatures"]
        out["mu"] = full["rerandomization_mu"]
    out["signature"] = {"r": full["signature"]["r"], "s": full["signature"]["s"]}
    out["message_ascii"] = full["message_ascii"]
    if "derivation" in full:  # hd-wallet build
        d = full["derivation"]
        out["derivation"] = {"path": d["path"], "additive_shift": d["additive_shift"], "child_public_key": d["child_public_key"],
                             "child_chain_code": d["child_chain_code"]}
    return out


def p3_main():
    aux_path = os.path.join(FIX, "full", "aux_info.json")
    if not os.path.exists(aux_path):
        sys.exit("fixtures/full/aux_info.json is missing (gitignored): regenerate it with the oracle first (README)")
    aux = load(os.path.join("full", "aux_info.json"))
    prot = load("protocols.json")
    with open(os.path.join(HERE, "primes.json")) as f:
        primes = json.load(f)
    full = {k: load(os.path.join("full", k + ".json")) for k in ("keygen", "presign", "sign")}
    vec = {
        "what": "generated by tools/cggmp24/emit_zig_vectors.py from tools/cggmp24/fixtures + primes.json (cggmp24 0.7.0 oracle); "
                "integers are signed base64 of the big-endian magnitude; do not edit",
        # parties 0..2 only: primes.json holds 6 parties since A5 (testdata/shapes.json has all)
        "primes": [{k: b64(q[k]) for k in ("p", "q", "hat_p", "hat_q")} for q in primes["parties"][:3]],
        "aux": {"N": [b64(x) for x in prot["aux_info"]["N"]],
                "pedersen": [{"hat_N": b64(r["hat_N"]), "s": b64(r["s"]), "t": b64(r["t"])} for r in prot["aux_info"]["ring_pedersen"]]},
        "aux_view": p3_aux_view(aux, AUX_VIEW_PARTY),
        "keygen": p3_keygen(full["keygen"]),
        "presign": p3_signing(full["presign"], prot["presign"]),
        "sign": p3_signing(full["sign"], prot["sign"]),
    }
    # the aux view's expected output equals the committed summary
    assert vec["aux_view"]["output"]["N"] == vec["aux"]["N"]
    with open(OUT_P3, "w") as f:
        json.dump(vec, f, sort_keys=True, separators=(",", ":"))
        f.write("\n")
    print(f"wrote {os.path.relpath(OUT_P3, HERE)}: {os.path.getsize(OUT_P3)} bytes", file=sys.stderr)


# ---------------------------------------------------------------------------------------------
# P5 hd-wallet: testdata/hd.json from the hd build's fixtures/hd/ (gitignored; the oracle's
# `hd-fixtures` mode regenerates it in ~15 s from fixtures/full/aux_info.json)

FIX_HD = os.path.join(FIX, "hd")
OUT_HD = os.path.join(HERE, "..", "..", "src", "cggmp24", "testdata", "hd.json")


def hd_main():
    if not os.path.isdir(FIX_HD):
        print("fixtures/hd/ missing: testdata/hd.json not regenerated (build with --features hd, run hd-fixtures; README)",
              file=sys.stderr)
        return
    full = {k: load(os.path.join("hd", k + ".json")) for k in ("keygen", "keygen_off", "presign", "sign", "derivations")}
    der = full["derivations"]
    vec = {
        "what": "generated by tools/cggmp24/emit_zig_vectors.py from tools/cggmp24/fixtures/hd (cggmp24 0.7.0 oracle, "
                "hd-wallet feature); integers are signed base64 of the big-endian magnitude; aux info = protocols.json's; do not edit",
        "keygen": p3_keygen(full["keygen"]),
        "keygen_off_with_field": p3_keygen(full["keygen_off"]),
        "derivations": {"parent": der["parent"],
                        "paths": [{"path": p["path"], "additive_shift": p["additive_shift"],
                                   "child_public_key": p["child_public_key"], "child_chain_code": p["child_chain_code"],
                                   "steps": [{k: st[k] for k in ("index", "shift", "child_public_key", "child_chain_code")}
                                             for st in p["steps"]]} for p in der["paths"]]},
        "presign": p3_signing(full["presign"], None),
        "sign": p3_signing(full["sign"], None),
    }
    vec["keygen"]["chain_code"] = full["keygen"]["chain_code"]
    assert vec["keygen"]["outputs"][0]["chain_code"] == vec["keygen"]["chain_code"]
    with open(OUT_HD, "w") as f:
        json.dump(vec, f, sort_keys=True, separators=(",", ":"))
        f.write("\n")
    print(f"wrote {os.path.relpath(OUT_HD, HERE)}: {os.path.getsize(OUT_HD)} bytes", file=sys.stderr)


# ---------------------------------------------------------------------------------------------
# A5 shapes: testdata/shapes.json (committed, compact) and fixtures/shapes/zig_full.json
# (gitignored, every view) from the oracle's `shapes` (+ hd build `hd-shape`) output in
# fixtures/shapes/ (gitignored; regenerate with the commands in README § Coverage).

FIX_SHAPES = os.path.join(FIX, "shapes")
OUT_SHAPES = os.path.join(HERE, "..", "..", "src", "cggmp24", "testdata", "shapes.json")
OUT_SHAPES_FULL = os.path.join(FIX_SHAPES, "zig_full.json")
SHAPES = [("n2t2", 2, 2), ("n5t3", 5, 3), ("n6t4", 6, 4)]
# Signer POSITIONS whose views are exact in the committed file; the others need the full file.
# (6, 4): position 0 only (keygen party 5, the highest index, first in the out-of-order list):
# every view of (6, 4) is ~320 KB, two ~180 KB, one 99 KB; the committed growth stays < 400 KB.
COMMITTED_VIEWS = {"n2t2": None, "n5t3": None, "n6t4": [0]}
HD_SHAPE = "n5t3"


def shape_aux_summary(aux):
    """Round-1 commitments, echoes, ρ and the round-2 decommitments without Πprm."""
    n = aux["n"]
    out = {"sid": aux["execution_id"], "n": n, "rho": aux["rho_xor"],
           "round1": [None] * n, "echo": [None] * n, "round2": [None] * n}
    for m in aux["transcript"]:
        k, v = next(iter(m["msg"].items()))
        j = m["from"]
        if k == "Round1":
            out["round1"][j] = byts(v["commitment"])
        elif k == "ReliabilityCheck":
            out["echo"][j] = byts(v)
        elif k == "Round2":
            out["round2"][j] = {"N": bi(v["N"]), "hat_N": bi(v["hat_N"]), "s": bi(v["s"]), "t": bi(v["t"]),
                                "rho_bytes": byts(v["rho_bytes"]), "decommit": byts(v["decommit"])}
    o = aux["outputs"][0]
    assert [bi(x) for x in o["N"]] == [r["N"] for r in out["round2"]]
    assert [bi(x["hat_N"]) for x in o["pedersen_params"]] == [r["hat_N"] for r in out["round2"]]
    return out


def shape_signing(ps, sg, views):
    """One record for presign + full signing (the oracle asserted rounds 1-3 identical and
    Round4 = the issued partials); with `views`, only what those signer positions need: the
    messages to them and, from them, Round2's Gamma/F/hat_F (their own β, β̂)."""
    # the sign file carries the presigning's public data only for the oracle's own combine check
    a, b = p3_signing(ps, None), p3_signing({k: v for k, v in sg.items() if k != "presignature_public_data_serde"}, None)
    for k in ("sid", "signers", "data_to_sign", "round1a", "round1b", "echo", "round2", "round3", "signature"):
        assert a[k] == b[k], k
    assert b["round4"] == a["partial_signatures"]
    rec = dict(a)
    rec["round4"] = b["round4"]
    t = len(rec["signers"])
    rec["views"] = list(range(t)) if views is None else views
    if views is not None:
        rec["round1b"] = [m for m in rec["round1b"] if m["to"] in views]
        rec["round2"] = [m if m["to"] in views else {"from": m["from"], "to": m["to"], "Gamma": m["Gamma"], "F": m["F"], "hat_F": m["hat_F"]}
                         for m in rec["round2"] if m["to"] in views or m["from"] in views]
    return rec


def shapes_main():
    if not os.path.isdir(FIX_SHAPES):
        print("fixtures/shapes/ missing: testdata/shapes.json not regenerated (oracle `shapes`; README)", file=sys.stderr)
        return
    with open(os.path.join(HERE, "primes.json")) as f:
        primes = json.load(f)
    assert len(primes["parties"]) >= 6, "primes.json: run `primes primes.json 6`"
    head = ("generated by tools/cggmp24/emit_zig_vectors.py from tools/cggmp24/fixtures/shapes + primes.json "
            "(cggmp24 0.7.0 oracle, A5 shapes); integers are signed base64 of the big-endian magnitude; do not edit")
    vec = {"what": head, "primes": [{k: b64(q[k]) for k in ("p", "q", "hat_p", "hat_q")} for q in primes["parties"]], "shapes": []}
    full = {"what": head + "; FULL (gitignored): every signer view, one aux-info party view per shape, the hd shape",
            "primes": vec["primes"], "shapes": []}
    for label, n, t in SHAPES:
        ld = lambda what: load(os.path.join("shapes", f"{label}_{what}.json"))
        aux, kg, ps, sg = ld("aux_info"), ld("keygen"), ld("presign"), ld("sign")
        assert aux["n"] == n and kg["n"] == n and kg["t"] == t
        base = {"label": label, "n": n, "t": t, "aux": shape_aux_summary(aux), "keygen": p3_keygen(kg)}
        vec["shapes"].append({**base, "signing": shape_signing(ps, sg, COMMITTED_VIEWS[label])})
        f = {**base, "signing": shape_signing(ps, sg, None), "aux_view": p3_aux_view(aux, n - 1)}
        if label == HD_SHAPE:
            hk, hp_, hs_ = ld("hd_keygen"), ld("hd_presign"), ld("hd_sign")
            hkg = p3_keygen(hk)
            hkg["chain_code"] = hk["chain_code"]
            f["hd"] = {"keygen": hkg, "signing": shape_signing(hp_, hs_, None)}
        full["shapes"].append(f)
    for path, v in ((OUT_SHAPES, vec), (OUT_SHAPES_FULL, full)):
        with open(path, "w") as fh:
            json.dump(v, fh, sort_keys=True, separators=(",", ":"))
            fh.write("\n")
        print(f"wrote {os.path.relpath(path, HERE)}: {os.path.getsize(path)} bytes", file=sys.stderr)
    for sh in vec["shapes"]:
        print(f"  {sh['label']}: {len(json.dumps(sh, sort_keys=True, separators=(',', ':')))} bytes committed", file=sys.stderr)


if __name__ == "__main__":
    main()
    p3_main()
    hd_main()
    shapes_main()
