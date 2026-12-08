"""Bech32 and Bech32m decode/encode for BTQ payment addresses.

The checksum follows BIP173 and BIP350. This module does not decide which
human-readable prefix a chain pays to; the faucet does that.
"""

from __future__ import annotations

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
GENERATOR = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
BECH32_CONST = 1
BECH32M_CONST = 0x2BC830A3


class Bech32Error(ValueError):
    """The string is not a well-formed Bech32 or Bech32m address."""


def polymod(values: list[int]) -> int:
    checksum = 1
    for value in values:
        top = checksum >> 25
        checksum = ((checksum & 0x1FFFFFF) << 5) ^ value
        for index, generator in enumerate(GENERATOR):
            if (top >> index) & 1:
                checksum ^= generator
    return checksum


def hrp_expand(hrp: str) -> list[int]:
    return [ord(char) >> 5 for char in hrp] + [0] + [ord(char) & 31 for char in hrp]


def checksum_encoding(hrp: str, data: list[int]) -> str | None:
    residue = polymod(hrp_expand(hrp) + data)
    if residue == BECH32_CONST:
        return "bech32"
    if residue == BECH32M_CONST:
        return "bech32m"
    return None


def convertbits(data: list[int], from_bits: int, to_bits: int, pad: bool) -> list[int] | None:
    accumulator = 0
    bits = 0
    result: list[int] = []
    max_value = (1 << to_bits) - 1
    max_accumulator = (1 << (from_bits + to_bits - 1)) - 1
    for value in data:
        if value < 0 or value >> from_bits:
            return None
        accumulator = ((accumulator << from_bits) | value) & max_accumulator
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            result.append((accumulator >> bits) & max_value)
    if pad:
        if bits:
            result.append((accumulator << (to_bits - bits)) & max_value)
    elif bits >= from_bits or ((accumulator << (to_bits - bits)) & max_value):
        return None
    return result


def decode(address: str) -> tuple[str, str, list[int]]:
    """Return (hrp, encoding, data without checksum)."""
    if address == "" or len(address) > 90:
        raise Bech32Error("length")
    if any(ord(char) < 33 or ord(char) > 126 for char in address):
        raise Bech32Error("character")
    if address.lower() != address and address.upper() != address:
        raise Bech32Error("mixed-case")
    lowered = address.lower()
    split_at = lowered.rfind("1")
    if split_at < 1 or split_at + 7 > len(lowered):
        raise Bech32Error("separator")
    hrp = lowered[:split_at]
    data: list[int] = []
    for char in lowered[split_at + 1 :]:
        index = CHARSET.find(char)
        if index == -1:
            raise Bech32Error("character")
        data.append(index)
    encoding = checksum_encoding(hrp, data)
    if encoding is None:
        raise Bech32Error("checksum")
    return hrp, encoding, data[:-6]


def encode(hrp: str, data: list[int], encoding: str) -> str:
    constant = BECH32_CONST if encoding == "bech32" else BECH32M_CONST
    if encoding not in ("bech32", "bech32m"):
        raise Bech32Error("encoding")
    residue = polymod(hrp_expand(hrp) + data + [0, 0, 0, 0, 0, 0]) ^ constant
    checksum = [(residue >> 5 * (5 - index)) & 31 for index in range(6)]
    return hrp + "1" + "".join(CHARSET[value] for value in data + checksum)


def encode_witness(hrp: str, version: int, program: bytes) -> str:
    if version < 0 or version > 16:
        raise Bech32Error("version")
    payload = convertbits(list(program), 8, 5, True)
    if payload is None:
        raise Bech32Error("program")
    encoding = "bech32" if version == 0 else "bech32m"
    return encode(hrp, [version] + payload, encoding)
