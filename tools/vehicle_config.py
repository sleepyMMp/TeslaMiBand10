"""Load and validate private Tesla vehicle build configuration."""
import hashlib
from pathlib import Path

import yaml
from cryptography.hazmat.primitives.asymmetric import ec


def vehicle_local_name(vin):
    return 'S' + hashlib.sha1(vin.encode('ascii')).hexdigest()[:16] + 'C'


def _mapping(value, name):
    if not isinstance(value, dict):
        raise ValueError(f'{name} must be a mapping')
    return value


def load_vehicle_config(path, root, *, vin=None, device=None, firmware_version=None,
                        key_file=None, expected_firmware='3.1.28'):
    root = Path(root).resolve()
    data = {}
    if path is not None:
        path = Path(path).resolve()
        with path.open() as stream:
            data = yaml.safe_load(stream) or {}
        _mapping(data, 'configuration')

    vehicle = dict(_mapping(data.get('vehicle', {}), 'vehicle'))
    target = dict(_mapping(data.get('device', {}), 'device'))
    display = _mapping(data.get('display', {}), 'display')
    if vin is not None:
        vehicle['vin'] = vin
    if device is not None:
        target['model'] = device
    if firmware_version is not None:
        target['firmware'] = firmware_version

    vin = str(vehicle.get('vin', '')).strip().upper()
    if len(vin) != 17 or not vin.isascii() or not vin.isalnum() or any(c in vin for c in 'IOQ'):
        raise ValueError('VIN must contain 17 ASCII letters/digits and exclude I, O and Q')
    if target.get('model') != 'o66cn':
        raise ValueError('only the o66cn target is supported by this build profile')
    if str(target.get('firmware', '')) != expected_firmware:
        raise ValueError(f'firmware version must exactly match {expected_firmware}')
    if display != {'orientation': 'portrait', 'width': 212, 'height': 520}:
        raise ValueError('display must be portrait 212 x 520')

    selected_key = key_file or data.get('key_file')
    if not selected_key:
        raise ValueError('a local Tesla P-256 key_file is required')
    key_path = Path(selected_key)
    if not key_path.is_absolute():
        key_path = root / key_path
    with key_path.resolve().open() as stream:
        key_data = _mapping(yaml.safe_load(stream), 'key file')
    try:
        private_hex = key_data['private_key_hex'].lower()
        public_hex = key_data['public_key_hex'].lower()
        private_bytes = bytes.fromhex(private_hex)
        public_bytes = bytes.fromhex(public_hex)
    except (KeyError, AttributeError, ValueError) as error:
        raise ValueError('invalid private_key_hex or public_key_hex') from error
    if len(private_bytes) != 32 or len(public_bytes) != 65 or public_bytes[:1] != b'\x04':
        raise ValueError('Tesla key must be P-256 with an uncompressed public key')
    try:
        private_key = ec.derive_private_key(int.from_bytes(private_bytes, 'big'), ec.SECP256R1())
    except ValueError as error:
        raise ValueError('invalid P-256 private scalar') from error
    numbers = private_key.public_key().public_numbers()
    derived_public = b'\x04' + numbers.x.to_bytes(32, 'big') + numbers.y.to_bytes(32, 'big')
    if derived_public != public_bytes:
        raise ValueError('public key does not match private key')

    return {
        'vin': vin,
        'vehicle_model': vehicle.get('model', 'Tesla Model 3 Highland'),
        'local_name': vehicle_local_name(vin),
        'device': target['model'],
        'firmware': expected_firmware,
        'orientation': 'portrait',
        'width': 212,
        'height': 520,
        'private_key_hex': private_hex,
        'public_key_hex': public_hex,
    }
