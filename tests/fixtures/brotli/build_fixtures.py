"""Regenerate the synthetic Brotli fixtures in this directory.

All files are tiny, inert byte strings. None is a working exploit or real malware.
Run: .venv/bin/python tests/fixtures/brotli/build_fixtures.py
"""
from pathlib import Path

PAD = b"\x00" * 64
FILES = {
    # Binaries (synthetic ELF-like stubs: magic + symbol/version strings only).
    "vulnerable_static.bin": b"\x7fELF" + PAD + b"BrotliDecoderDecompressStream\x00" + PAD + b"brotli 1.1.0\x00" + PAD,
    "fixed_static.bin": b"\x7fELF" + PAD + b"BrotliDecoderDecompressStream\x00" + PAD + b"brotli 1.2.1\x00" + PAD,
    "symbol_no_version.bin": b"\x7fELF" + PAD + b"BrotliDecoderDecompressStream\x00" + PAD,
    "benign_no_brotli.bin": b"\x7fELF" + PAD + b"libz inflate 1.3.0\x00" + PAD,
    "version_no_symbol.bin": b"\x7fELF" + PAD + b"brotli 1.1.0 (docs only)\x00" + PAD,
    # Payloads. Benign: a small valid stream (uncompressed meta-block "hello").
    "benign_payload.br": b"\x0b\x02\x80hello\x03",
    # Malformed: structurally invalid header bytes (non-weaponized; rejected by decoders).
    "malformed_payload.br": bytes([0x1B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x07, 0x07, 0x07, 0x07]),
}

if __name__ == "__main__":
    here = Path(__file__).parent
    for name, data in FILES.items():
        (here / name).write_bytes(data)
