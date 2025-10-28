# 6_generate_fakeca_and_attacker.py
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization, hashes
from cryptography import x509
from cryptography.x509.oid import NameOID
import datetime

BASE = Path(".")
atk_dir = BASE / "usuarios" / "atacante"
atk_dir.mkdir(parents=True, exist_ok=True)

def save_pem(path, data: bytes):
    path.write_bytes(data)
    print("Wrote:", path)

# Fake CA
fake_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
fake_name = x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME, u"BR"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"FakeCA"),
    x509.NameAttribute(NameOID.COMMON_NAME, u"FakeCA"),
])
fake_cert = x509.CertificateBuilder()\
    .subject_name(fake_name).issuer_name(fake_name)\
    .public_key(fake_key.public_key())\
    .serial_number(x509.random_serial_number())\
    .not_valid_before(datetime.datetime.utcnow() - datetime.timedelta(days=1))\
    .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=365))\
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)\
    .sign(private_key=fake_key, algorithm=hashes.SHA256())

save_pem(atk_dir / "fakeCA.key.pem", fake_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.TraditionalOpenSSL,
    encryption_algorithm=serialization.NoEncryption()))
save_pem(atk_dir / "fakeCA.crt.pem", fake_cert.public_bytes(serialization.Encoding.PEM))

# Attacker cert signed by FakeCA
atk_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
atk_name = x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME, u"BR"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"Atacante"),
    x509.NameAttribute(NameOID.COMMON_NAME, u"Atacante"),
    x509.NameAttribute(NameOID.EMAIL_ADDRESS, u"atacante@example.com"),
])
atk_cert = x509.CertificateBuilder()\
    .subject_name(atk_name).issuer_name(fake_cert.subject)\
    .public_key(atk_key.public_key())\
    .serial_number(x509.random_serial_number())\
    .not_valid_before(datetime.datetime.utcnow() - datetime.timedelta(days=1))\
    .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=365))\
    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)\
    .sign(private_key=fake_key, algorithm=hashes.SHA256())

save_pem(atk_dir / "atacante.key.pem", atk_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.TraditionalOpenSSL,
    encryption_algorithm=serialization.NoEncryption()))
save_pem(atk_dir / "atacante.crt.pem", atk_cert.public_bytes(serialization.Encoding.PEM))

print("FakeCA e atacante gerados em:", atk_dir)
