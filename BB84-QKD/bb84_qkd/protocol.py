
from dataclasses import dataclass, field
import math
import random
import secrets
import hmac
import hashlib
from .crypto import privacy_amplify, key_bits_to_bytes
from .quantum import photon_loss_probability, measure_bit

FINAL_KEY_BITS = 256
MAX_QUBITS = 200_000

@dataclass
class BB84Session:
    n: int
    eve_present: bool = False
    noise_level: float = 0.0
    distance_km: float = 0.0
    pns_rate: float = 0.0
    loss_prob: float = 0.0
    num_lost: int = 0
    sifted_count: int = 0
    sample_size: int = 0
    sample_qber: float = 1.0
    qber_bound: float = 1.0
    accepted: bool = False
    reason: str = 'not_run'
    leaked_bits: int = 0
    pns_leak_in_remaining: int = 0
    available_bits: int = 0
    final_key: list[int] = field(default_factory=list, repr=False)
    bob_final_key: list[int] = field(default_factory=list, repr=False)
    keys_match: bool = False
    seeded: bool = False
    delta: float = 1e-6

    def public_stats(self):
        return {k:v for k,v in vars(self).items() if k not in ('final_key','bob_final_key')}


def binary_entropy(p):
    return 0.0 if p in (0,1) else -p*math.log2(p)-(1-p)*math.log2(1-p)


def qber_upper_bound(observed_rate, sample_size, delta=1e-6, remaining=None):
    if not 0 <= observed_rate <= 1 or not 0 < delta < 1:
        raise ValueError('invalid rate or delta')
    if sample_size <= 0 or remaining == 0:
        return 1.0

    eps = math.sqrt(math.log(1/delta)/(2*sample_size))
    if remaining is not None:
        eps *= (sample_size+remaining)/remaining
    return min(1.0, observed_rate+eps)


def reconcile(alice_bits, bob_bits, block_size=32, passes=8, rng=None):
    if len(alice_bits)!=len(bob_bits) or block_size<2 or passes<1:
        raise ValueError('invalid reconciliation parameters')
    rng = rng or secrets.SystemRandom()
    corrected = list(bob_bits)
    leaked = 0
    for _ in range(passes):
        order=list(range(len(alice_bits))); rng.shuffle(order)
        for start in range(0,len(order),block_size):
            block=order[start:start+block_size]
            leaked += 2
            if sum(alice_bits[i]^corrected[i] for i in block)%2 == 0: continue
            while len(block)>1:
                left=block[:len(block)//2]; leaked+=2
                block=left if sum(alice_bits[i]^corrected[i] for i in left)%2 else block[len(left):]
            corrected[block[0]]^=1
    return corrected, leaked


def run_bb84(n, eve_present=False, noise_level=0., distance_km=0., pns_rate=0., sample_fraction=.25, threshold=.11, delta=1e-6, block_size=128, security_margin=64, *, intercept_rate=None, seed=None, detector_efficiency=1., dark_count=0.):
    if not isinstance(n,int) or not 1<=n<=MAX_QUBITS: raise ValueError('qubits must be 1 to 200000')
    rate = float(eve_present) if intercept_rate is None else intercept_rate
    if any(not 0<=x<=1 for x in (noise_level,pns_rate,rate,detector_efficiency,dark_count)) or not 0<sample_fraction<1 or not 0<threshold<=.11 or not 0<delta<1 or security_margin<0 or block_size<2:
        raise ValueError('invalid simulation parameters')
    s=BB84Session(n,rate>0,noise_level,distance_km,pns_rate,seeded=seed is not None,delta=delta)
    rng=secrets.SystemRandom() if seed is None else random.Random(seed)
    s.loss_prob=photon_loss_probability(distance_km)
    a=[]; b=[]; tags=[]
    for _ in range(n):
        bit,ab,bb=(rng.randrange(2) for _ in range(3))
        detected=rng.random() < (1-s.loss_prob)*detector_efficiency
        dark=not detected and rng.random()<dark_count
        if not detected and not dark: s.num_lost+=1; continue
        if ab!=bb: continue
        x, basis=bit,ab
        if rng.random()<rate:
            basis=rng.randrange(2); x=measure_bit(bit,ab,basis,rng)
        y=measure_bit(x,basis,bb,rng)

        if dark or rng.random()<noise_level: y=rng.randrange(2)
        a.append(bit); b.append(y); tags.append(rng.random()<pns_rate)
    s.sifted_count=len(a); s.sample_size=int(len(a)*sample_fraction)
    if not s.sample_size or s.sample_size==len(a): s.reason='insufficient_sample'; return s
    sample=set(rng.sample(range(len(a)),s.sample_size)); keep=[i for i in range(len(a)) if i not in sample]
    s.sample_qber=sum(a[i]!=b[i] for i in sample)/s.sample_size
    s.qber_bound=qber_upper_bound(s.sample_qber,s.sample_size,delta,len(keep))
    if s.qber_bound>threshold: s.reason='qber_bound_exceeds_threshold'; return s
    a=[a[i] for i in keep]; b=[b[i] for i in keep]; s.pns_leak_in_remaining=sum(tags[i] for i in keep)

    b,s.leaked_bits=reconcile(a,b,block_size,rng=rng)

    tag,vs=privacy_amplify(a, min(64,len(a)))
    bt,_=privacy_amplify(b,len(tag),vs)
    s.leaked_bits+=len(tag)
    if not hmac.compare_digest(bytes(tag),bytes(bt)): s.reason='reconciliation_failed'; return s

    s.available_bits=max(0,math.floor(len(a)*(1-binary_entropy(min(.5,s.qber_bound))))-s.leaked_bits-s.pns_leak_in_remaining-security_margin)
    if s.available_bits<FINAL_KEY_BITS: s.reason='insufficient_estimated_entropy'; return s
    s.final_key,public_seed=privacy_amplify(a,FINAL_KEY_BITS)
    s.bob_final_key,_=privacy_amplify(b,FINAL_KEY_BITS,public_seed)
    s.keys_match=hmac.compare_digest(bytes(s.final_key),bytes(s.bob_final_key))
    s.accepted=s.keys_match; s.reason='simulation_checks_passed' if s.accepted else 'key_mismatch'
    if not s.accepted: s.final_key=[]; s.bob_final_key=[]
    return s


def estimate_required_n(message_bytes=0,noise_level=0.,distance_km=0.,pns_rate=0.):
    if message_bytes<0 or not 0<=noise_level<=1 or not 0<=pns_rate<=1: raise ValueError('invalid estimator parameters')
    yield_rate=(1-photon_loss_probability(distance_km))*.375*max(.02,1-binary_entropy(min(.5,noise_level/2+.06))-.125-pns_rate)
    return min(MAX_QUBITS,max(12000,math.ceil(1024/max(yield_rate,1e-12))))


def run_bb84_autoscale(message_bytes=0,eve_present=False,noise_level=0.,distance_km=0.,pns_rate=0.,explicit_n=None,max_retries=4):
    if not 1<=max_retries<=8: raise ValueError('invalid retry count')
    n=explicit_n if explicit_n is not None else estimate_required_n(message_bytes,noise_level,distance_km,pns_rate)
    for _ in range(max_retries):
        s=run_bb84(n,eve_present,noise_level,distance_km,pns_rate)
        if s.accepted or explicit_n is not None or eve_present or n==MAX_QUBITS or s.reason!='insufficient_estimated_entropy': return s
        n=min(MAX_QUBITS,n*2)
    return s


def session_key_bytes(session):
    if not session.accepted or not session.keys_match or session.seeded: raise ValueError('no usable unseeded demonstration key')
    return key_bits_to_bytes(session.final_key)
