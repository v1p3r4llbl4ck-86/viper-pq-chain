# SPDX-License-Identifier: BUSL-1.1
# Raw ML-DSA-65 public key (hex) -> SubjectPublicKeyInfo PEM (RFC 9881,
# OID 2.16.840.1.101.3.4.3.18). Standard library only.
import base64, sys

def der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b

def tlv(tag, body):
    return bytes([tag]) + der_len(len(body)) + body

raw = bytes.fromhex(open(sys.argv[1]).read().strip())
oid = bytes.fromhex("0609608648016503040312")
spki = tlv(0x30, tlv(0x30, oid) + tlv(0x03, b"\x00" + raw))
b64 = base64.b64encode(spki).decode()
print("-----BEGIN PUBLIC KEY-----")
for i in range(0, len(b64), 64):
    print(b64[i:i + 64])
print("-----END PUBLIC KEY-----")
