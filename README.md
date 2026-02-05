# ceth

A BIP39 mnemonic generator and Ethereum key deriver written in C. Because why use a battle-tested library when you can mass produce bugs from scratch?

## What it does

- Generates BIP39 seed phrases (12, 18, or 24 words)
- Derives 512-bit seeds via PBKDF2-HMAC-SHA512
- Derives BIP32 hierarchical deterministic keys
- Computes Ethereum addresses via Keccak-256
- Ships with a hand-rolled Keccak-256 implementation, because we enjoy pain

## Usage

```bash
make
./ceth                  # 12-word mnemonic
./ceth 256              # 24-word mnemonic
./ceth 128 --eth        # mnemonic + ETH private key & address
./ceth --test           # run test vectors
./ceth --validate file  # validate a mnemonic from file
```

## Dependencies

- OpenSSL (`libcrypto`) - for SHA-256, HMAC-SHA512, PBKDF2, secp256k1
- A C compiler that hasn't given up on life

## Testing

```bash
cd test
npm install
node validate.js "your twelve word mnemonic goes here and also here yes"
```

Cross-validates mnemonics, seeds, and entropy against the official JS `bip39` library.

## Bug Hall of Fame

This codebase once contained **10 simultaneous bugs** across the entire BIP39/BIP32/Keccak pipeline, including but not limited to:

- Treating bits as bytes in `memcpy` (a classic)
- A wordlist missing "donkey" (1527 words shifted by one, nobody noticed)
- Appending the salt to the password before hashing (security through obscurity, accidentally)
- A BIP32 hardened derivation that forgot to include the private key (minor detail)
- A Keccak-256 with wrong padding AND wrong permutation (impressively broken)
- Hashing the private key instead of the public key for the ETH address (so close yet so far)

All bugs have been squashed. Probably.

## License

Use at your own risk. Not responsible for lost funds, existential dread, or mass donkey-related incidents.
