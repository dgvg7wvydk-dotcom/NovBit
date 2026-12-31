#!/usr/bin/env python3
"""Read-only verification of the NOVBIT header sample, not a consensus implementation."""
import hashlib
import json
from pathlib import Path
import struct
import sys

FORMAT = struct.Struct('<I32sQ32s32sQIQ')
DOMAIN = b'NOVBIT-BLOCK-HEADER-V1'
SAMPLE_SHA256 = '750d320513e16890327c8d31eea04b7209da0efb930f8ca2110080031f28fd4d'
START = bytes.fromhex('94bd2f6f4ad1aeb6d74373a82de0732d8d84665efbe2088107fc897e6216f96d')
NETWORK = bytes.fromhex('044fe72ee104c335a44df2ab0c62552bcf49c62c52682238b9d0dd8c6ed10e11')
SAMPLE_TARGET = 0xFFFF << (8 * (0x20 - 3))
CHECKPOINTS = {120: (213, '00a539ccbfa939a4df0df1008bb0aac7f558a3244208e0ee76cef19af6ba89dd', 0x7800),
               202: (295, '0001238b97a3f29fb8ee438193c8e0580b45b9b1114343dc42f1cf95d45044c1', 0xca00)}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def inspect_headers(data):
    require(len(data) == 202 * FORMAT.size, 'incorrect sample length')
    prior, work, previous_time = START, 0, None
    result = []
    for i, offset in enumerate(range(0, len(data), FORMAT.size), 1):
        raw = data[offset:offset+FORMAT.size]
        version, network, height, parent, commitment, timestamp, bits, nonce = FORMAT.unpack(raw)
        require(network == NETWORK and version == 8, f'profile mismatch at header {i}')
        require(height == 93+i and parent == prior, f'chain link mismatch at header {i}')
        require(previous_time is None or timestamp > previous_time, f'timestamp sequence at header {i}')
        # Only the constant declared difficulty of this fixed laboratory sample is supported.
        require(bits == 0x2000ffff, f'unsupported sample target at header {i}')
        digest = hashlib.sha256(DOMAIN + raw).digest()
        require(int.from_bytes(digest, 'big') <= SAMPLE_TARGET, f'proof of work mismatch at header {i}')
        work += (1 << 256) // (SAMPLE_TARGET+1)
        prior, previous_time = digest, timestamp
        if i in CHECKPOINTS:
            require((height, digest.hex(), work) == CHECKPOINTS[i], f'reference mismatch at header {i}')
            result.append({'headers': i, 'height': height, 'tip': digest.hex(), 'sample_work': work})
    return result


def verify_sample(data):
    report = inspect_headers(data)
    require(hashlib.sha256(data).hexdigest() == SAMPLE_SHA256, 'sample SHA-256 mismatch')
    return report


def main():
    try:
        path = Path(__file__).with_name('headers.bin')
        with path.open('rb') as f:
            data = f.read(202*FORMAT.size + 1)
        print(json.dumps({'status': 'PASS', 'scope': 'headers only', 'checkpoints': verify_sample(data)}, indent=2))
    except (OSError, ValueError, struct.error) as error:
        print(json.dumps({'status': 'FAIL', 'error': str(error)}))
        return 1
    return 0

if __name__ == '__main__':
    sys.exit(main())
