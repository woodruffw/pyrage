import unittest

from pyrage import RecipientError, tag

from test.utils import age_recipient


class TestRecipient(unittest.TestCase):
    def test_from_str(self):
        with self.assertWarns(FutureWarning):
            recipient = tag.Recipient.from_str(age_recipient("tag"))
        self.assertIsInstance(recipient, tag.Recipient)
        self.assertEqual(str(recipient), age_recipient("tag"))

    def test_from_str_invalid(self):
        with (
            self.assertRaisesRegex(RecipientError, "invalid Bech32 encoding"),
            self.assertWarns(FutureWarning),
        ):
            tag.Recipient.from_str("badprefix")


if __name__ == "__main__":
    unittest.main()
