# MuSig2 Coordinator

BIP327 MuSig2: aggregate n pubkeys into one Taproot output key, and run a full n-of-n signing session with partial-signature verification, ending in a plain BIP340 signature.

Standard library only. Offline. No dependencies.

## Install

```bash
pip install git+https://github.com/deyman12/musig2-coordinator.git
```

## Usage

```bash
musig2-coordinator keyagg <pubkey1> <pubkey2>
musig2-coordinator sign "pay invoice 42"
```

## Notes

- The sign command coordinates all rounds in one process for testing and teaching. In production each signer keeps their secret and secnonce on their own machine; never collect other people's secret keys.
- Secnonces are destroyed after use, as BIP327 requires: nonce reuse leaks the secret key.

## License

MIT
