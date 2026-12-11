#!/usr/bin/env python3
"""Build the Tesla Dashboard watchface: PIC bridge, Lua app and install package.

Two inputs are not part of this repository (see README): the target firmware
image, and the stock watchface container the package is repacked from.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_image import linked_binary
from watchface import repack
from vehicle_config import load_vehicle_config

WATCHFACE_ID = '000000399921'
WATCHFACE_TITLE = 'Tesla Dashboard'
REVISION = 'tesla-dashboard-r3-native-portrait-connection'
PACKAGE_NAME = 'TeslaDashboard.bin'
TARGET_FIRMWARE_VERSION = '3.1.28'
# Runtime image of the target: file offset 0 maps here in the code view.
IMAGE_BASE = 0x0c0a0000

# Firmware words fingerprinted into the build manifest in addition to the
# entries listed in native/abi.h: allocator wrappers, BLE callback dispatch
# sites, and the attribute type switch with its labels.
EXTRA_FINGERPRINTS = [
    0x0c47643c, 0x0c4764ac, 0x0c4764fc,
    0x0c121d0c, 0x0c121d1c,
    0x0c4c8320, 0x0c4c8358, 0x0c4c837c, 0x0c4c83ce, 0x0c4c83fe, 0x0c4c843c, 0x0c4c8498,
    0x0c4d573c, 0x0c4d574c, 0x0c4d57f0, 0x0c4d5800, 0x0c4d5834,
]

COMPILE_FLAGS = [
    '--target=arm-none-eabi', '-march=armv8-m.main', '-mthumb', '-mfloat-abi=soft',
    '-ffreestanding', '-fPIC', '-fno-builtin', '-fno-common', '-fno-stack-protector',
    '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-fno-jump-tables',
    '-ffunction-sections', '-fdata-sections', '-fstack-usage',
    '-Os', '-Wall', '-Wextra', '-Werror',
]


def run(*args):
    subprocess.run([str(x) for x in args], check=True)


def lua(value):
    """Serialize a Python value as a Lua literal for the loader profile."""
    if isinstance(value, dict):
        return '{' + ',\n'.join(f'[{json.dumps(k)}]={lua(v)}' for k, v in value.items()) + '}'
    if isinstance(value, list):
        return '{' + ','.join(lua(x) for x in value) + '}'
    if isinstance(value, str):
        return json.dumps(value)
    if type(value) is int:
        return str(value)
    raise ValueError(f'unsupported Lua value {value!r}')


def metadata(firmware):
    """Target profile, plus the firmware words every recovered entry depends on."""
    profile = json.loads((ROOT / 'tools/target-profile.json').read_text())
    if profile['schema'] != 1:
        raise ValueError('unsupported target profile schema')
    if hashlib.sha256(firmware).hexdigest() != profile['firmware_sha256']:
        raise ValueError('firmware SHA-256 mismatch')
    result = {k: v for k, v in profile.items() if k != 'fingerprint_spans'}
    result.update({k: int(v, 16) for k, v in result.items() if isinstance(v, str) and v.startswith('0x')})
    result['fingerprints'] = []
    for item in profile['fingerprint_spans']:
        address, size = int(item['address'], 16), item['size']
        offset = address - IMAGE_BASE
        if address % 4 or size % 4 or not 4 <= size <= 256 or not 0 <= offset <= len(firmware) - size:
            raise ValueError('invalid fingerprint span')
        result['fingerprints'].append(dict(address=address, words=list(struct.unpack_from(f'<{size // 4}I', firmware, offset))))
    return result


def resolve_firmware(firmware):
    profile = metadata(firmware)
    abi = (ROOT / 'native/abi.h').read_text()
    addresses = set(int(x, 16) & ~3 for x in re.findall(r'FW\((0x[0-9a-f]+)', abi))
    addresses = sorted(addresses | {a & ~3 for a in EXTRA_FINGERPRINTS})
    evidence = []
    for address in addresses:
        data = firmware[address - IMAGE_BASE:address - IMAGE_BASE + 16]
        profile['fingerprints'].append(dict(address=address, words=list(struct.unpack('<4I', data))))
        evidence.append(dict(address=f'0x{address:08x}', bytes=data.hex(), sha256=hashlib.sha256(data).hexdigest()))

    return profile, evidence


def compile_native(work):
    objects = []
    tesla_root = ROOT / 'native/tesla'
    sources = [ROOT / 'native/entry.S', ROOT / 'native/bridge.c',
               tesla_root / 'tesla.c', tesla_root / 'protobuf.c',
               tesla_root / 'crypto_rpc.c']
    sources += sorted((tesla_root / 'bearssl/src').glob('*.c'))
    for source in sources:
        obj = work / (source.stem + '.o')
        run(os.environ.get('CC', 'clang'), *COMPILE_FLAGS,
            '-I', ROOT / 'native', '-I', tesla_root, '-I', tesla_root / 'bearssl/include',
            '-c', source, '-o', obj)
        objects.append(obj)
    elf = work / 'payload.elf'
    run(os.environ.get('LD') or shutil.which('ld.lld') or 'arm-none-eabi-ld',
        '-static', '--gc-sections', '--emit-relocs', '-e', 'o66_entry',
        '-T', ROOT / 'native/payload.ld', '-o', elf, *objects)
    image = linked_binary(elf)
    image += bytes(-len(image) % 4)
    return image


def build(out, firmware_path, template_path, *, config_path=None, vin=None,
          device=None, firmware_version=None, key_file=None, rebuild_native=False):
    out, work = Path(out), Path(out) / 'build'
    out.mkdir(parents=True, exist_ok=True)
    work.mkdir(exist_ok=True)
    profile, evidence = resolve_firmware(Path(firmware_path).read_bytes())
    vehicle = load_vehicle_config(
        config_path, ROOT, vin=vin, device=device, firmware_version=firmware_version,
        key_file=key_file, expected_firmware=TARGET_FIRMWARE_VERSION,
    )

    prebuilt = ROOT / 'prebuilt'
    image = compile_native(work) if rebuild_native else (prebuilt / 'payload.bin').read_bytes()
    if not (128 <= len(image) <= 32768 and len(image) % 4 == 0 and image[4:8] == bytes(4)):
        raise ValueError('invalid native payload')
    profile.update(image_size=len(image), image_crc=zlib.crc32(image))
    profile_source = 'return ' + lua(profile) + '\n'
    if not rebuild_native and (prebuilt / 'profile.lua').read_text() != profile_source:
        raise ValueError('prebuilt profile does not match the payload and target firmware')
    (out / 'payload.bin').write_bytes(image)
    (out / 'profile.lua').write_text(profile_source)
    (out / 'abi-evidence.json').write_text(
        json.dumps(dict(firmware_sha256=profile['firmware_sha256'], spans=evidence), indent=2) + '\n')

    # The watchface runs as a single Lua chunk: every module is inlined in the
    # order the entry script expects. Private configuration is intentionally
    # local to the generated chunk and is never printed in build metadata.
    source = 'local native=(function()\n' + (ROOT / 'lua/loader.lua').read_text() + '\nend)()\n'
    source += 'local profile=(function()\n' + profile_source + '\nend)()\n'
    source += 'local VehicleConfig=(function()\nreturn ' + lua(vehicle) + '\nend)()\n'
    source += 'local image=(' + json.dumps(image.hex()) + '):gsub("..",function(x)return string.char(tonumber(x,16))end)\n'
    source += 'local BLE=(function()\n' + (ROOT / 'lua/transport.lua').read_text() + '\nend)()\n'
    source += 'local Link=(function()\n' + (ROOT / 'lua/vehicle_link.lua').read_text() + '\nend)()\n'
    source += 'local Crypto=(function()\n' + (ROOT / 'lua/tesla_crypto.lua').read_text() + '\nend)()\n'
    source += 'local Protocol=(function()\n' + (ROOT / 'lua/tesla_protocol.lua').read_text() + '\nend)()\n'
    source += 'local Controller=(function()\n' + (ROOT / 'lua/tesla_controller.lua').read_text() + '\nend)()\n'
    source += 'local Dashboard=(function()\n' + (ROOT / 'lua/dashboard.lua').read_text() + '\nend)()\n'
    source += 'local Display=(function()\n' + (ROOT / 'lua/display.lua').read_text() + '\nend)()\n'
    source += (ROOT / 'lua/main.lua').read_text()
    lua_output = work / 'main.lua'
    lua_output.write_text(source)
    if luac := os.environ.get('LUAC'):
        run(luac, '-p', lua_output)
    (out / PACKAGE_NAME).write_bytes(repack(
        Path(template_path).read_bytes(), source.encode(), face_id=WATCHFACE_ID,
        title=WATCHFACE_TITLE,
    ))

    names = ['payload.bin', 'profile.lua', 'abi-evidence.json', 'build/main.lua', PACKAGE_NAME]
    manifest = dict(revision=REVISION, target=profile['target_id'], firmware_sha256=profile['firmware_sha256'],
                    device_status='NOT_PROBED', package_status='FORMAL',
                    image_size=len(image), image_crc=zlib.crc32(image),
                    watchface_id=WATCHFACE_ID, watchface_title=WATCHFACE_TITLE,
                    lua_source='build/main.lua', vin_configured=True,
                    capabilities={
                        'vehicle_validation': 'NOT_PROBED',
                        'display_rotation': 'LANDSCAPE_WIDGETS_PHYSICAL_PORTRAIT_DEVICE_NOT_PROBED',
                        'connection_page': 'HOST_TESTED_DEVICE_NOT_PROBED',
                        'screen_keep_awake': 'AUTHENTICATED_FOREGROUND_SCREEN_SESSION',
                        'automatic_screen_off': 'SYSTEM_POLICY',
                        'background_connection': 'KEEP_READY_LINK_NO_SCREEN_OFF_SCAN_OR_RECONNECT',
                        'mtu_negotiation': 'NOT_IMPLEMENTED_FIXED_MTU_20',
                        'private_key_storage': 'PLAINTEXT_IN_GENERATED_LUA',
                        'counter_rollback_protection': 'NOT_IMPLEMENTED',
                    },
                    files={n: dict(size=(out / n).stat().st_size,
                                   sha256=hashlib.sha256((out / n).read_bytes()).hexdigest()) for n in names})
    (out / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(json.dumps(manifest, indent=2))
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--firmware', type=Path,
                        default=Path(os.environ.get('O66_FIRMWARE', ROOT / 'firmware/vela_ap.bin')))
    parser.add_argument('--template', type=Path,
                        default=Path(os.environ.get('O66_WATCHFACE_TEMPLATE', ROOT / 'firmware/watchface-template.bin')))
    parser.add_argument('--output', type=Path, default=ROOT / 'dist')
    parser.add_argument('--config', type=Path,
                        default=Path(os.environ.get('TESLA_VEHICLE_CONFIG', ROOT / 'config/vehicle.local.yaml')))
    parser.add_argument('--vin', help='17-character VIN; overrides the private YAML configuration')
    parser.add_argument('--device', help='target device code; must match the recovered profile')
    parser.add_argument('--firmware-version', help='actual band firmware version; must match the recovered profile')
    parser.add_argument('--key-file', type=Path, help='local P-256 key YAML; overrides key_file in the configuration')
    parser.add_argument('--rebuild-native', action='store_true', help='compile the native payload using Clang and a linker')
    args = parser.parse_args()
    build(args.output.resolve(), args.firmware, args.template, config_path=args.config,
          vin=args.vin, device=args.device, firmware_version=args.firmware_version, key_file=args.key_file,
          rebuild_native=args.rebuild_native)



if __name__ == '__main__':
    main()
