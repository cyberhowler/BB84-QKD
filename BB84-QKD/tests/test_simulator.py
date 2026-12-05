import unittest
from cryptography.exceptions import InvalidTag
from bb84_qkd.protocol import run_bb84, session_key_bytes, qber_upper_bound, MAX_QUBITS
from bb84_qkd.crypto import privacy_amplify, encrypt_message, decrypt_message, key_bits_to_bytes
from bb84_qkd.quantum import photon_loss_probability

class Tests(unittest.TestCase):
    def test_ideal(self):
        s=run_bb84(12000,seed=42); self.assertTrue(s.accepted); self.assertEqual(s.sample_qber,0); self.assertEqual(len(s.final_key),256); self.assertEqual(s.final_key,s.bob_final_key)
        self.assertNotIn('final_key',s.public_stats()); self.assertNotIn('bob_final_key',s.public_stats())
        with self.assertRaises(ValueError): session_key_bytes(s)
    def test_eve(self):
        s=run_bb84(12000,intercept_rate=1,seed=42); self.assertFalse(s.accepted); self.assertAlmostEqual(s.sample_qber,.25,delta=.04); self.assertEqual(s.final_key,[])
    def test_noise(self):
        s=run_bb84(12000,noise_level=1,seed=42); self.assertFalse(s.accepted); self.assertAlmostEqual(s.sample_qber,.5,delta=.05)
    def test_loss(self):
        self.assertAlmostEqual(photon_loss_probability(50),.9); self.assertFalse(run_bb84(1000,detector_efficiency=0,seed=42).accepted)
    def test_too_small(self): self.assertFalse(run_bb84(1,seed=42).accepted)
    def test_limits(self):
        for n in (0,MAX_QUBITS+1):
            with self.assertRaises(ValueError): run_bb84(n)
        with self.assertRaises(ValueError): run_bb84(100,noise_level=float('nan'))
    def test_toeplitz(self):
        a,seed=privacy_amplify([1,0,1],2,b'\x0b'); self.assertEqual(a,[1,0]); self.assertEqual(privacy_amplify([1,0,1],2,seed)[0],a)
        with self.assertRaises(ValueError): privacy_amplify([1],2)
    def test_roundtrip_tamper(self):
        s=run_bb84(12000); self.assertTrue(s.accepted); n,c=encrypt_message(b'hello',session_key_bytes(s)); k=key_bits_to_bytes(s.bob_final_key); self.assertEqual(decrypt_message(c,k,n),b'hello')
        with self.assertRaises(InvalidTag): decrypt_message(c[:-1]+bytes([c[-1]^1]),k,n)
    def test_bound(self): self.assertEqual(qber_upper_bound(0,0),1); self.assertGreater(qber_upper_bound(0,100,remaining=300),qber_upper_bound(0,100))
    def test_tagged(self): self.assertFalse(run_bb84(12000,pns_rate=1,seed=42).accepted)

if __name__=='__main__': unittest.main()
