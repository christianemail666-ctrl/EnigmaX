import base64
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass

@dataclass
class Policy:
    role: str = "read_only"      # read_only | reply
    expires_at: int = 0          # unix timestamp, 0 = bez expirace
    max_opens: int = 0           # 0 = neomezeně

def derive_key(password: str, salt: bytes, iterations: int = 200_000) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=32)

def xor_stream(data: bytes, key: bytes, nonce: bytes) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < len(data):
        block = hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest()
        out.extend(block)
        counter += 1
    return bytes(a ^ b for a, b in zip(data, out[:len(data)]))

def pack_message(plaintext: bytes, sender: str, recipient: str, passphrase: str, policy: Policy) -> str:
    salt = os.urandom(16)
    nonce = os.urandom(16)
    key = derive_key(passphrase, salt)
    cipher = xor_stream(plaintext, key, nonce)

    header = {
        "v": 1,
        "from": sender,
        "to": recipient,
        "ts": int(time.time()),
        "acl": {
            "role": policy.role,
            "exp": policy.expires_at,
            "max_opens": policy.max_opens,
        },
        "salt": base64.urlsafe_b64encode(salt).decode(),
        "nonce": base64.urlsafe_b64encode(nonce).decode(),
    }
    header_raw = json.dumps(header, separators=(",", ":")).encode("utf-8")
    mac = hmac.new(key, header_raw + cipher, hashlib.sha256).digest()

    envelope = {
        "h": base64.urlsafe_b64encode(header_raw).decode(),
        "c": base64.urlsafe_b64encode(cipher).decode(),
        "m": base64.urlsafe_b64encode(mac).decode(),
    }
    raw_env = json.dumps(envelope, separators=(",", ":")).encode("utf-8")
    return "ENX1:" + base64.urlsafe_b64encode(raw_env).decode()

def unpack_message(packet: str, expected_recipient: str, passphrase: str, current_opens: int = 0) -> tuple[bytes, dict]:
    if not packet.startswith("ENX1:"):
        raise ValueError("Neplatný formát balíčku")
    raw_env = base64.urlsafe_b64decode(packet[5:].encode())
    envelope = json.loads(raw_env.decode("utf-8"))

    header_raw = base64.urlsafe_b64decode(envelope["h"].encode())
    cipher = base64.urlsafe_b64decode(envelope["c"].encode())
    mac = base64.urlsafe_b64decode(envelope["m"].encode())
    header = json.loads(header_raw.decode("utf-8"))

    if header.get("to") != expected_recipient:
        raise PermissionError("Balíček není určen pro tohoto příjemce")

    acl = header.get("acl", {})
    exp = int(acl.get("exp", 0))
    if exp and int(time.time()) > exp:
        raise PermissionError("Platnost balíčku vypršela")

    max_opens = int(acl.get("max_opens", 0))
    if max_opens and current_opens >= max_opens:
        raise PermissionError("Byl překročen limit otevření")

    salt = base64.urlsafe_b64decode(header["salt"].encode())
    nonce = base64.urlsafe_b64decode(header["nonce"].encode())
    key = derive_key(passphrase, salt)

    expected_mac = hmac.new(key, header_raw + cipher, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected_mac):
        raise ValueError("Poškozený nebo podvržený balíček (MAC nesedí)")

    plaintext = xor_stream(cipher, key, nonce)
    return plaintext, header

if __name__ == "__main__":
    pkt = pack_message(
        b"Ahoj, schuzka v 18:00 na strese.",
        sender="chris_key",
        recipient="sarka_key",
        passphrase="tajne-heslo-test",
        policy=Policy(role="read_only", expires_at=int(time.time()) + 3600, max_opens=3),
    )
    print("PACKET:", pkt[:90] + "...")
    msg, hdr = unpack_message(pkt, "sarka_key", "tajne-heslo-test", current_opens=0)
    print("DECODED:", msg.decode("utf-8"))
