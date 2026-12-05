import tempfile
import unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from bb84_qkd.keystore import seal, unseal, unseal_hex, list_metadata
from bb84_qkd.protocol import run_bb84, session_key_bytes

class VaultTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'vault.db'; self.password='test-only-password'
        self.key=session_key_bytes(run_bb84(12000))
    def seal(self): return seal(b'hi',self.key,self.password,self.path)[0]
    def test_roundtrip_and_replay(self):
        token=self.seal(); self.assertEqual(unseal(token,self.password,self.path),b'hi')
        with self.assertRaisesRegex(ValueError,'already decrypted'): unseal(token,self.password,self.path)
        row=list_metadata(self.path)[0]; self.assertEqual(row['status'],'consumed'); self.assertTrue(row['consumed_utc'])
    def test_wrong_password_and_tamper(self):
        token=self.seal()
        with self.assertRaisesRegex(ValueError,'Authentication failed'): unseal(token,'wrong',self.path)
        import base64
        prefix,payload=token.rsplit('.',1); raw=bytearray(base64.urlsafe_b64decode(payload)); raw[-1]^=1
        with self.assertRaisesRegex(ValueError,'Authentication failed'): unseal(prefix+'.'+base64.urlsafe_b64encode(raw).decode(),self.password,self.path)
        self.assertEqual(unseal(token,self.password,self.path),b'hi')
    def test_fresh_nonce(self):
        self.seal(); self.seal(); rows=list_metadata(self.path); self.assertNotEqual(rows[0]['nonce'],rows[1]['nonce'])
    def test_concurrent_consumption(self):
        token=self.seal()
        def attempt(_):
            try: return unseal(token,self.password,self.path)
            except ValueError: return None
        with ThreadPoolExecutor(max_workers=2) as pool: results=list(pool.map(attempt,range(2)))
        self.assertEqual(results.count(b'hi'),1)

    def test_hex_roundtrip(self):
        import base64
        token=self.seal()
        raw=base64.urlsafe_b64decode(token.rsplit('.',1)[1])
        args=(raw[12:].hex(),self.key.hex(),raw[:12].hex())
        with self.assertRaisesRegex(ValueError,'Key mismatch'):
            unseal_hex(args[0],bytes(b ^ 1 for b in self.key).hex(),args[2],self.password,self.path)
        self.assertEqual(unseal_hex(*args,self.password,self.path),b'hi')
        with self.assertRaisesRegex(ValueError,'already decrypted'):
            unseal_hex(*args,self.password,self.path)

    def test_password_minimum(self):
        with self.assertRaisesRegex(ValueError,'at least 7 characters'):
            seal(b'hi',self.key,'abcdef',self.path)
        token=seal(b'hi',self.key,'abcdefg',self.path)[0]
        self.assertEqual(unseal(token,'abcdefg',self.path),b'hi')
