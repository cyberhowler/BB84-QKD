import argparse
import base64
import sys
import getpass
import json
from .keystore import seal, unseal, unseal_hex, list_metadata, default_path
from .protocol import run_bb84, session_key_bytes
from .crypto import encrypt_message, decrypt_message, key_bits_to_bytes
from .reporting import report


def main(argv=None):
    p=argparse.ArgumentParser(description='Educational BB84 simulator; not secure QKD')
    sub=p.add_subparsers(dest='mode',required=True)
    d=sub.add_parser('demo'); d.add_argument('-n','--num-qubits',type=int,default=12000)
    d.add_argument('--eve',action='store_true'); d.add_argument('--intercept-rate',type=float)
    for flag,default in [('noise',0.),('distance-km',0.),('pns-rate',0.),('detector-efficiency',1.),('dark-count',0.)]: d.add_argument('--'+flag,type=float,default=default)
    d.add_argument('--seed',type=int); d.add_argument('--message',default='Hello BB84'); d.add_argument('--explain',action='store_true')
    e=sub.add_parser('encrypt'); e.add_argument('message', nargs='?'); e.add_argument('-n','--num-qubits',type=int,default=12000)
    q=sub.add_parser('decrypt'); q.add_argument('ciphertext'); q.add_argument('key', nargs='?'); q.add_argument('nonce', nargs='?')
    k=sub.add_parser('keys')
    for cmd in (e,q,k): cmd.add_argument('--vault',default=str(default_path()))
    args=p.parse_args(argv)
    if args.mode in ('encrypt','decrypt','keys'):
        try:
            if args.mode=='keys':
                print(json.dumps(list_metadata(args.vault),indent=2)); return
            password=getpass.getpass('Vault password: ')
            if args.mode=='encrypt':
                if password != getpass.getpass('Confirm vault password: '): raise ValueError('Passwords do not match')
                message=args.message if args.message is not None else getpass.getpass('Message: ')
                s=run_bb84(args.num_qubits)
                if not s.accepted: raise ValueError('BB84 session rejected: '+s.reason)
                key=session_key_bytes(s)
                token,key_id,created,nonce=seal(message.encode(),key,password,args.vault)
                ciphertext=base64.urlsafe_b64decode(token.rsplit('.',1)[1])[12:]
                print('Ciphertext:',ciphertext.hex()); print('Key:',key.hex()); print('Nonce:',nonce)
                print('Key ID:',key_id); print('Created UTC:',created)
                print('Warning: exported key is secret; one-time policy can be bypassed outside this vault.', file=sys.stderr)
            else:
                if (args.key is None) != (args.nonce is None): raise ValueError('Supply both key and nonce, or a legacy token')
                plaintext=unseal(args.ciphertext,password,args.vault) if args.key is None else unseal_hex(args.ciphertext,args.key,args.nonce,password,args.vault)
                print('Plaintext:',plaintext.decode('utf-8'))
            return
        except (ValueError, OSError, EOFError) as exc: p.exit(1, 'Error: '+str(exc)+'\n')

    try:
        s=run_bb84(args.num_qubits,args.eve,args.noise,args.distance_km,args.pns_rate,intercept_rate=args.intercept_rate,seed=args.seed,detector_efficiency=args.detector_efficiency,dark_count=args.dark_count)
        report(s)
        if args.explain: print('Statistical simulation only; no physical or proven secret key.')
        if s.accepted and not s.seeded:
            nonce,cipher=encrypt_message(args.message.encode(),session_key_bytes(s))
            print('Local AES-GCM round trip:',decrypt_message(cipher,key_bits_to_bytes(s.bob_final_key),nonce)==args.message.encode())
        if not s.accepted: raise SystemExit(1)
    except ValueError as e: p.error(str(e))
