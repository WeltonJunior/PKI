# 3_generate_user.py
import sys
from pathlib import Path
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization, hashes
import datetime
import json

BASE = Path(".")

if len(sys.argv) != 4:
    print("Uso: python 3_generate_user.py <nome> <cpf_sem_pontos> <email>")
    print("Ex: python 3_generate_user.py joao 12345678900 joao@example.com")
    sys.exit(1)

name, cpf, email = sys.argv[1], sys.argv[2], sys.argv[3]

def save_pem(path: Path, data: bytes):
    path.write_bytes(data)
    print("Wrote:", path)

def load_intermediate():
    key = serialization.load_pem_private_key((BASE / "ca-intermediaria" / "private" / "intermediate.key.pem").read_bytes(), password=None)
    cert = x509.load_pem_x509_certificate((BASE / "ca-intermediaria" / "certs" / "intermediate.crt.pem").read_bytes())
    return key, cert

def gen_user(name, cpf, email):
    inter_key, inter_cert = load_intermediate()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, u"BR"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"MiniICP"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, u"Usuarios"),
        x509.NameAttribute(NameOID.COMMON_NAME, name),
        x509.NameAttribute(NameOID.SERIAL_NUMBER, cpf),
        x509.NameAttribute(NameOID.EMAIL_ADDRESS, email),
    ])
    cert = x509.CertificateBuilder()\
        .subject_name(subject).issuer_name(inter_cert.subject)\
        .public_key(key.public_key())\
        .serial_number(x509.random_serial_number())\
        .not_valid_before(datetime.datetime.utcnow() - datetime.timedelta(days=1))\
        .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=825))\
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)\
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=True,
                                     key_encipherment=True, data_encipherment=False,
                                     key_agreement=False, key_cert_sign=False, crl_sign=False,
                                     encipher_only=False, decipher_only=False),
                       critical=True)\
        .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(email)]), critical=False)\
        .sign(private_key=inter_key, algorithm=hashes.SHA256())

    user_dir = BASE / "usuarios" / name.lower()
    user_dir.mkdir(parents=True, exist_ok=True)
    save_pem(user_dir / f"{name.lower()}.key.pem",
             key.private_bytes(encoding=serialization.Encoding.PEM,
                               format=serialization.PrivateFormat.TraditionalOpenSSL,
                               encryption_algorithm=serialization.NoEncryption()))
    save_pem(user_dir / f"{name.lower()}.crt.pem",
             cert.public_bytes(serialization.Encoding.PEM))
    print(f"Usuario {name} gerado em {user_dir}")

if __name__ == "__main__":
    gen_user(name, cpf, email)
