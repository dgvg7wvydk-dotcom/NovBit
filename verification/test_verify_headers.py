import unittest
from pathlib import Path
from verify_headers import verify_sample, inspect_headers, FORMAT

DATA = Path(__file__).with_name('headers.bin').read_bytes()

class SampleTests(unittest.TestCase):
    def test_correct(self):
        r = verify_sample(DATA)
        self.assertEqual([(x['headers'], x['height'], x['sample_work']) for x in r], [(120,213,30720),(202,295,51712)])

    def test_truncated(self):
        with self.assertRaises(ValueError): verify_sample(DATA[:-1])

    def test_extra_byte(self):
        with self.assertRaises(ValueError): verify_sample(DATA+b'\x00')

    def test_corrupted_parent(self):
        corrupted = bytearray(DATA); corrupted[44] ^= 1
        with self.assertRaises(ValueError): inspect_headers(corrupted)

    def test_reordered(self):
        k = FORMAT.size
        with self.assertRaises(ValueError): inspect_headers(DATA[k:2*k]+DATA[:k]+DATA[2*k:])

    def test_wrong_profile(self):
        corrupted = bytearray(DATA); corrupted[4] ^= 1
        with self.assertRaises(ValueError): inspect_headers(corrupted)

if __name__ == '__main__': unittest.main()
