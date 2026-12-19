"""Print a sandbox image's boot measurements: database-pcrs.py <image directory>

Follows aws-nitro-enclaves-image-format. Firecracker starts a confidential
sandbox with the PCIE and PCIE_VIRTIO flags, which only PCR0 covers.
"""

import hashlib
import json
import sys
from pathlib import Path

PCIE = 1 << 6
PCIE_VIRTIO = 1 << 9


def measure(*parts):
    digest = hashlib.sha384(b"".join(parts)).digest()
    return hashlib.sha384(bytes(48) + digest).hexdigest()


def measurements(kernel, command_line, initrd):
    flags = (PCIE | PCIE_VIRTIO).to_bytes(2, "big")
    return {
        "PCR0": measure(kernel, command_line, initrd, flags),
        "PCR1": measure(kernel, command_line, initrd),
        "PCR2": measure(),
    }


if __name__ == "__main__":
    image = Path(sys.argv[1])
    files = [(image / name).read_bytes() for name in ("vmlinuz", "cmdline", "initrd.img")]
    print(json.dumps(measurements(*files), indent=2))
