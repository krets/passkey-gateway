"""A minimal software WebAuthn authenticator (packed-less "none" attestation, ES256),
so in-process tests drive the real py_webauthn verification end to end."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import struct

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class SoftAuthenticator:
    def __init__(self, rp_id: str):
        self.rp_id = rp_id
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cred_id = os.urandom(16)
        self.user_handle: bytes | None = None
        self.counter = 0

    def _cose_key(self) -> bytes:
        nums = self.key.public_key().public_numbers()
        return cbor2.dumps({1: 2, 3: -7, -1: 1, -2: nums.x.to_bytes(32, "big"),
                            -3: nums.y.to_bytes(32, "big")})

    def _auth_data(self, flags: int, attested: bool) -> bytes:
        self.counter += 1
        data = hashlib.sha256(self.rp_id.encode()).digest() + bytes([flags]) + struct.pack(">I", self.counter)
        if attested:
            data += bytes(16) + struct.pack(">H", len(self.cred_id)) + self.cred_id + self._cose_key()
        return data

    @staticmethod
    def _client_data(kind: str, options: dict, origin: str) -> bytes:
        return json.dumps({"type": kind, "challenge": options["challenge"], "origin": origin,
                           "crossOrigin": False}).encode()

    def register(self, options: dict, origin: str) -> dict:
        self.user_handle = unb64u(options["user"]["id"])
        client_data = self._client_data("webauthn.create", options, origin)
        att = cbor2.dumps({"fmt": "none", "attStmt": {},
                           "authData": self._auth_data(0x45, attested=True)})  # UP|UV|AT
        return {"id": b64u(self.cred_id), "rawId": b64u(self.cred_id), "type": "public-key",
                "clientExtensionResults": {}, "authenticatorAttachment": "platform",
                "response": {"clientDataJSON": b64u(client_data), "attestationObject": b64u(att),
                             "transports": ["internal"]}}

    def assertion(self, options: dict, origin: str, uv: bool = True) -> dict:
        allowed = [c["id"] for c in options.get("allowCredentials") or []]
        if allowed and b64u(self.cred_id) not in allowed:
            raise ValueError("credential not allowed by options")
        client_data = self._client_data("webauthn.get", options, origin)
        auth_data = self._auth_data(0x05 if uv else 0x01, attested=False)  # UP(|UV)
        sig = self.key.sign(auth_data + hashlib.sha256(client_data).digest(),
                            ec.ECDSA(hashes.SHA256()))
        return {"id": b64u(self.cred_id), "rawId": b64u(self.cred_id), "type": "public-key",
                "clientExtensionResults": {}, "authenticatorAttachment": "platform",
                "response": {"clientDataJSON": b64u(client_data), "authenticatorData": b64u(auth_data),
                             "signature": b64u(sig),
                             "userHandle": b64u(self.user_handle) if self.user_handle else None}}
