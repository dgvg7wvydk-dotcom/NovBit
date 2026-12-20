# NOVBIT

A peer-to-peer digital currency in the spirit of Bitcoin's early days.
Proof of work, a capped supply of about 21 million coins, and a whole node in one Python file, with no dependencies.

Read the whitepaper: [NOVBIT whitepaper.pdf](NOVBIT%20whitepaper.pdf)

## Key facts

| Parameter | Value |
| --- | --- |
| Block reward | 50 NOVBIT, halved every 210,000 blocks |
| Maximum supply | about 21,000,000 NOVBIT |
| Block time | about 10 minutes |
| Proof of work | SHA-256 |
| Signatures | ECDSA on secp256k1 |
| Genesis block | December 20, 2026 |

## Quick start

You need Python 3.8 or later. Nothing else to install.

```
python novbit.py demo                      # see the whole system work in a few seconds
python novbit.py node --port 5000 --mine   # run a node and start mining
python novbit.py balance                   # check your balance (while your node runs)
python novbit.py send <address> <amount>   # send NOVBIT
```

Your wallet is created automatically in `wallet.json`.
**Back it up and never share it: it holds your private key.**

## Join the network

To connect to another node and mine together:

```
python novbit.py node --port 5000 --peer http://<node-address>:5000 --mine
```

## Status

NOVBIT is an experimental, educational project. It has no guaranteed value and is not an investment.
See the "Security and limitations" section of the whitepaper.

## License

MIT
