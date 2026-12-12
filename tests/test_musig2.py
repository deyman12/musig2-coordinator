import hashlib
import sys
sys.path.insert(0, "src")
from musig2_coordinator.cli import aggregate, sign_session
from musig2_coordinator.musig2 import individual_pk


def test_keyagg_and_sign():
    pubkeys = [individual_pk(s).hex() for s in (11, 22, 33)]
    agg = aggregate(pubkeys)
    assert len(agg) == 64
    result = sign_session(
        [11, 22, 33],
        hashlib.sha256(b"hello").digest())
    assert result["aggregate_pubkey"] == agg
    assert result["valid"]


if __name__ == "__main__":
    import traceback
    failed = 0
    for _name, _fn in sorted(globals().items()):
        if _name.startswith("test_") and callable(_fn):
            try:
                _fn()
                print(f"PASS {_name}")
            except Exception:
                failed += 1
                traceback.print_exc()
    raise SystemExit(1 if failed else 0)
