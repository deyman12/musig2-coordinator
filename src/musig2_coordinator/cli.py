"""MuSig2 Coordinator CLI (BIP327).

keyagg: aggregate pubkeys into the Taproot output key.
sign:   run a full n-of-n session locally from secret
        keys (hidden input, comma-separated hex) and
        verify the final BIP340 signature. In production
        each signer runs their own round; this coordinates
        the math in one place for testing and teaching.
"""
import argparse
import getpass
import hashlib
import sys

from musig2_coordinator.bip340 import verify as schnorr_verify
from musig2_coordinator.musig2 import (
    individual_pk, key_agg, nonce_agg, nonce_gen,
    partial_sig_agg, partial_sig_verify, sign, xonly_pk)


def aggregate(pubkeys_hex):
    pubkeys = [bytes.fromhex(p) for p in pubkeys_hex]
    ctx = key_agg(pubkeys)
    return xonly_pk(ctx).hex()


def sign_session(secrets_list, message: bytes) -> dict:
    pubkeys = [individual_pk(s) for s in secrets_list]
    agg = xonly_pk(key_agg(pubkeys))
    secnonces, pubnonces = [], []
    for secret, pk in zip(secrets_list, pubkeys):
        secnonce, pubnonce = nonce_gen(
            secret.to_bytes(32, "big"), pk, agg,
                                       message)
        secnonces.append(bytearray(secnonce))
        pubnonces.append(pubnonce)
    aggnonce = nonce_agg(pubnonces)
    psigs = []
    for secret, secnonce, pubnonce, pk in zip(
            secrets_list, secnonces, pubnonces, pubkeys):
        psig = sign(secnonce, secret, aggnonce, pubkeys,
                    message)
        if not partial_sig_verify(psig, pubnonce, pk,
                                  aggnonce, pubkeys,
                                  message):
            raise ValueError("partial signature invalid")
        psigs.append(psig)
    signature = partial_sig_agg(psigs, aggnonce, pubkeys,
                                message)
    return {
        "aggregate_pubkey": agg.hex(),
        "signature": signature.hex(),
        "valid": schnorr_verify(agg, message, signature),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="musig2-coordinator")
    sub = parser.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keyagg")
    k.add_argument("pubkeys", nargs="+",
                   help="33-byte compressed pubkeys, hex")
    s = sub.add_parser("sign")
    s.add_argument("message")
    args = parser.parse_args(argv)
    if args.cmd == "keyagg":
        try:
            print(aggregate(args.pubkeys))
        except Exception as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        return 0
    keys = getpass.getpass(
        "Secret keys (hex, comma-separated, hidden): ")
    try:
        secrets_list = [int(x.strip(), 16)
                        for x in keys.split(",") if x.strip()]
        message = hashlib.sha256(
            args.message.encode()).digest()
        result = sign_session(secrets_list, message)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for key, value in result.items():
        print(f"{key:20} {value}")
    print("message was hashed with SHA256 before signing",
          file=sys.stderr)
    return 0 if result["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
