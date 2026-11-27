"""Select the protocol suites from the five pinned Wycheproof JSON files.

Copyright C2SP Wycheproof contributors. Test data is Apache-2.0.
Upstream C2SP/wycheproof revision 65ca494727a52944c204441c860b039e6786b99b.
"""
from hashlib import sha1
import json
from pathlib import Path
import sys

SOURCES = {
    "aes_gcm_siv": "9e04eee7242e5e1a4542d226b80e67e76e546f9e",
    "ecdsa_secp256r1_sha256_p1363": "d5c41c1d498a69f81e9ddf49bc217217e1ccc2b8",
    "x25519": "1ffa8e68f2c11a321376cda748a48ed0d85f5beb",
    "hpke_x25519_decrypt": "21fb5411b48baf397a822227497208e5b67ebdf3",
    "hpke_x25519_encap": "1d86e592c6ad782c966f073003c77b3d5af244de",
}
P256_ORDER = int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)


def run(root):
    for source, blob_hash in SOURCES.items():
        data = (root / f"{source}_test.json").read_bytes()
        if sha1(f"blob {len(data)}\0".encode() + data).hexdigest() != blob_hash:
            raise ValueError(f"wrong blob for {source}")
        for group in json.loads(data)["testGroups"]:
            if source == "aes_gcm_siv" and group["keySize"] != 256:
                continue
            if source.startswith("hpke") and (group["kemId"], group["kdfId"], group["aeadId"]) != (32, 1, 1):
                continue
            for t in group["tests"]:
                accepted = t["result"] != "invalid"
                if source == "aes_gcm_siv":
                    fields = [t[k] for k in ("key", "iv", "aad", "msg", "ct", "tag")]
                elif source == "ecdsa_secp256r1_sha256_p1363":
                    sig = t["sig"]
                    accepted &= len(sig) == 128 and 0 < int(sig[64:], 16) <= P256_ORDER // 2
                    fields = [group["publicKey"]["uncompressed"], t["msg"], sig]
                elif source == "x25519":
                    accepted &= not ({"NonCanonicalPublic", "ZeroSharedSecret"} & set(t["flags"]))
                    fields = [t[k] for k in ("private", "public", "shared")]
                elif source == "hpke_x25519_decrypt":
                    accepted &= "NonCanonicalEncLargeOrder" not in t["flags"]
                    fields = [t[k] for k in ("skRm", "enc", "info", "aad", "ct", "pt")]
                else:
                    accepted &= "NonCanonicalPkRmLargeOrder" not in t["flags"]
                    fields = [t[k] for k in ("pkRm", "ikmE", "info", "aad", "pt", "enc", "ct")]
                print(source, t["tcId"], int(accepted), *[value or "-" for value in fields])


if __name__ == "__main__":
    run(Path(sys.argv[1]))
