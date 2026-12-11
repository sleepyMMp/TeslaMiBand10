#!/usr/bin/env python3
"""Generate a local Tesla virtual-key P-256 keypair without printing secrets."""
import argparse
import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--force', action='store_true')
    args = parser.parse_args()
    path = args.output.resolve()
    if path.exists() and not args.force:
        raise SystemExit(f'refusing to overwrite {path}; use --force')
    path.parent.mkdir(parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    private = key.private_numbers().private_value.to_bytes(32, 'big')
    public = key.public_key().public_numbers()
    public_bytes = b'\x04' + public.x.to_bytes(32, 'big') + public.y.to_bytes(32, 'big')
    temporary = path.with_name(path.name + '.tmp')
    with temporary.open('x') as f:
        f.write('# Local Tesla virtual key. Never commit or share this file.\n')
        f.write(f'private_key_hex: "{private.hex()}"\n')
        f.write(f'public_key_hex: "{public_bytes.hex()}"\n')
    os.chmod(temporary, 0o600)
    temporary.replace(path)
    print(f'Wrote private key to {path} (mode 600); private key was not printed.')
    print(f'Public key (uncompressed P-256): {public_bytes.hex()}')


if __name__ == '__main__':
    main()
