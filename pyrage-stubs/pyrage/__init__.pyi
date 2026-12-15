from io import BufferedIOBase
from typing import Sequence, Union

from pyrage import passphrase, plugin, pq, ssh, tag, tagpq, x25519
from pyrage.plugin import IdentityPluginV1, RecipientPluginV1
from pyrage.pq import Identity as PQIdentity
from pyrage.pq import Recipient as PQRecipient
from pyrage.ssh import Identity as SSHIdentity
from pyrage.ssh import Recipient as SSHRecipient
from pyrage.tag import Recipient as TagRecipient
from pyrage.tagpq import Recipient as TagPQRecipient
from pyrage.x25519 import Identity as X25519Identity
from pyrage.x25519 import Recipient as X25519Recipient

_Identity = Union[PQIdentity, SSHIdentity, X25519Identity, IdentityPluginV1]
_Recipient = Union[
    PQRecipient,
    SSHRecipient,
    TagRecipient,
    TagPQRecipient,
    X25519Recipient,
    RecipientPluginV1,
]

__all__ = (
    "ssh",
    "tag",
    "tagpq",
    "x25519",
    "pq",
    "passphrase",
    "plugin",
    "encrypt",
    "encrypt_file",
    "encrypt_io",
    "decrypt",
    "decrypt_file",
    "decrypt_io",
    "RecipientError",
    "IdentityError",
    "EncryptError",
    "DecryptError",
)

class RecipientError(Exception): ...
class IdentityError(Exception): ...
class EncryptError(Exception): ...
class DecryptError(Exception): ...

def encrypt(
    plaintext: bytes,
    recipients: Sequence[_Recipient],
    armored: bool = False,
) -> bytes: ...
def encrypt_file(
    infile: str,
    outfile: str,
    recipients: Sequence[_Recipient],
    armored: bool = False,
) -> None: ...
def encrypt_io(
    in_io: BufferedIOBase,
    out_io: BufferedIOBase,
    recipients: Sequence[_Recipient],
    armored: bool = False,
) -> bytes: ...
def decrypt(ciphertext: bytes, identities: Sequence[_Identity]) -> bytes: ...
def decrypt_file(
    infile: str, outfile: str, identities: Sequence[_Identity]
) -> None: ...
def decrypt_io(
    in_io: BufferedIOBase, out_io: BufferedIOBase, identities: Sequence[_Identity]
) -> None: ...
