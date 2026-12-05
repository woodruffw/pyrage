import os
import tempfile
import unittest
from contextlib import contextmanager
from io import BytesIO
from typing import Generator

from parameterized import parameterized

import pyrage

from .utils import age_recipient, ssh_keypair


class TestPyrage(unittest.TestCase):
    @contextmanager
    def _assert_futurewarning_if_not_pq(self, identity_type) -> Generator:

        if identity_type == pyrage.x25519:
            with self.assertWarns(FutureWarning):
                yield
        else:
            yield

    def test_encrypt_fails_with_no_receipients(self):
        with self.assertRaisesRegex(pyrage.EncryptError, "Missing recipients"):
            pyrage.encrypt(b"test", [])

    @parameterized.expand(
        (_armored, _identity_type)
        for _armored in (True, False)
        for _identity_type in (pyrage.x25519, pyrage.pq)
    )
    def test_roundtrip(self, armored, identity_type):
        with self._assert_futurewarning_if_not_pq(identity_type):
            identity = identity_type.Identity.generate()

        recipient = identity.to_public()

        encrypted = pyrage.encrypt(b"test", [recipient], armored=armored)
        decrypted = pyrage.decrypt(encrypted, [identity])

        self.assertEqual(b"test", decrypted)

    @parameterized.expand(
        (_armored, _identity_type)
        for _armored in (True, False)
        for _identity_type in (pyrage.x25519, pyrage.pq)
    )
    def test_roundtrip_io_fh(self, armored, identity_type):
        with self._assert_futurewarning_if_not_pq(identity_type):
            identity = identity_type.Identity.generate()

        recipient = identity.to_public()
        with tempfile.TemporaryFile() as unencrypted:
            unencrypted.write(b"test")
            unencrypted.seek(0)
            with tempfile.TemporaryFile() as encrypted:
                pyrage.encrypt_io(unencrypted, encrypted, [recipient], armored=armored)
                encrypted.seek(0)
                with tempfile.TemporaryFile() as decrypted:
                    pyrage.decrypt_io(encrypted, decrypted, [identity])
                    decrypted.seek(0)
                    unencrypted.seek(0)
                    self.assertEqual(unencrypted.read(), decrypted.read())

    @parameterized.expand(
        (_armored, _identity_type)
        for _armored in (True, False)
        for _identity_type in (pyrage.x25519, pyrage.pq)
    )
    def test_roundtrip_io_bytesio(self, armored, identity_type):
        with self._assert_futurewarning_if_not_pq(identity_type):
            identity = identity_type.Identity.generate()

        recipient = identity.to_public()
        unencrypted = BytesIO(b"test")
        encrypted = BytesIO()
        decrypted = BytesIO()
        pyrage.encrypt_io(unencrypted, encrypted, [recipient], armored=armored)
        encrypted.seek(0)
        pyrage.decrypt_io(encrypted, decrypted, [identity])
        decrypted.seek(0)
        unencrypted.seek(0)
        self.assertEqual(unencrypted.read(), decrypted.read())

    @parameterized.expand([(pyrage.x25519,), (pyrage.pq,)])
    def test_roundtrip_io_fail(self, identity_type):
        with self._assert_futurewarning_if_not_pq(identity_type):
            identity = identity_type.Identity.generate()
        recipient = identity.to_public()

        with self.assertRaises(TypeError):
            input = "test"
            output = BytesIO()
            pyrage.encrypt_io(input, output, [recipient])  # ty: ignore[invalid-argument-type]

        with self.assertRaises(TypeError):
            input = BytesIO()
            output = "test"
            pyrage.encrypt_io(input, output, [recipient])  # ty: ignore[invalid-argument-type]

        with self.assertRaises(TypeError):
            input = "test"
            output = BytesIO()
            pyrage.decrypt_io(input, output, [identity])  # ty: ignore[invalid-argument-type]

        with self.assertRaises(TypeError):
            input = BytesIO()
            output = "test"
            pyrage.decrypt_io(input, output, [identity])  # ty: ignore[invalid-argument-type]

    @parameterized.expand(
        (_armored, _identity_type)
        for _armored in (True, False)
        for _identity_type in (pyrage.x25519, pyrage.pq)
    )
    def test_roundtrip_file(self, armored, identity_type):
        with self._assert_futurewarning_if_not_pq(identity_type):
            identity = identity_type.Identity.generate()
        recipient = identity.to_public()

        with tempfile.TemporaryDirectory() as tempdir:
            unencrypted = os.path.join(tempdir, "unencrypted")
            encrypted = os.path.join(tempdir, "encrypted")
            decrypted = os.path.join(tempdir, "decrypted")

            with open(unencrypted, "wb") as file:
                file.write(b"test")

            pyrage.encrypt_file(unencrypted, encrypted, [recipient], armored=armored)
            pyrage.decrypt_file(encrypted, decrypted, [identity])

            with open(unencrypted, "rb") as file1:
                with open(decrypted, "rb") as file2:
                    self.assertEqual(file1.read(), file2.read())

    @parameterized.expand([(pyrage.x25519,), (pyrage.pq,)])
    def test_decrypt_fails_wrong_recipient(self, identity_type):
        with self._assert_futurewarning_if_not_pq(identity_type):
            alice = identity_type.Identity.generate()
            bob = identity_type.Identity.generate()

        # alice encrypts to herself
        encrypted = pyrage.encrypt(b"test", [alice.to_public()])

        # bob tries to decrypt and fails
        with self.assertRaisesRegex(pyrage.DecryptError, "No matching keys found"):
            pyrage.decrypt(encrypted, [bob])

        # one key matches, so decryption succeeds
        decrypted = pyrage.decrypt(encrypted, [alice, bob])
        self.assertEqual(b"test", decrypted)

    @parameterized.expand([(False,), (True,)])
    def test_pq_matrix(self, armored):
        recipients = []

        age_identity = pyrage.pq.Identity.generate()
        recipients.append(age_identity.to_public())

        # tag (only encryption - so no identity)
        recipients.append(pyrage.tagpq.Recipient.from_str(age_recipient("tagpq")))

        # Encrypt to all recipients, decode using the identity.
        encrypted = pyrage.encrypt(b"test matrix", recipients, armored=armored)
        self.assertEqual(b"test matrix", pyrage.decrypt(encrypted, [age_identity]))

    @parameterized.expand([(False,), (True,)])
    def test_roundtrip_matrix(self, armored):
        identities = []
        recipients = []

        with self.assertWarns(FutureWarning):
            age_identity = pyrage.x25519.Identity.generate()
        identities.append(age_identity)
        recipients.append(age_identity.to_public())

        # tag (only encryption - so no identity)
        with self.assertWarns(FutureWarning):
            recipients.append(pyrage.tag.Recipient.from_str(age_recipient("tag")))

        for filename in ["ed25519", "rsa4096", "rsa2048"]:
            pubkey, privkey = ssh_keypair(filename)
            identities.append(pyrage.ssh.Identity.from_buffer(privkey.encode()))
            with self.assertWarns(FutureWarning):
                recipients.append(pyrage.ssh.Recipient.from_str(pubkey))

        # Encrypt to all recipients, decode using each identity.
        encrypted = pyrage.encrypt(b"test matrix", recipients, armored=armored)
        for identity in identities:
            self.assertEqual(b"test matrix", pyrage.decrypt(encrypted, [identity]))

    @parameterized.expand(
        (_armored, _pq_recipient)
        for _armored in (True, False)
        for _pq_recipient in (
            pyrage.pq.Identity.generate().to_public(),
            pyrage.tagpq.Recipient.from_str(age_recipient("tagpq")),
        )
    )
    def test_pq_mixed(self, armored, _pq_recipient):
        """
        Tests that trying to mix pq and non-pq recipients fail with an somewhat
        understandable error message
        """
        with self.assertWarns(FutureWarning):
            recipients = [
                # both pq and non-pq
                _pq_recipient,
                pyrage.x25519.Identity.generate().to_public(),
            ]

        with self.assertRaisesRegex(
            pyrage.EncryptError,
            r"Cannot encrypt to a recipient with labels '[\u2068]?postquantum[\u2069]?' alongside a recipient with no labels",
        ):
            pyrage.encrypt(b"test matrix", recipients, armored=armored)


if __name__ == "__main__":
    unittest.main()
