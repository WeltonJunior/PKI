# 2_generate_intermediate.py
from pathlib import Path
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization, hashes
import datetime
import json

BASE = Path(".")
DB_FILE = BASE / "ca_db.json"

def save_pem(path: Path, data: bytes):
    path.write_bytes(data)
    print("Wrote:", path)

def next_serial(db, ca_name):
    s = db[ca_name]["serial"]
    db[ca_name]["serial"] = s + 1
    DB_FILE.write_text(json.dumps(db, indent=2))
    return s

def load_root():
    key = serialization.load_pem_private_key((BASE / "raiz-ca" / "private" / "rootCA.key.pem").read_bytes(), password=None)
    cert = x509.load_pem_x509_certificate((BASE / "raiz-ca" / "certs" / "rootCA.crt.pem").read_bytes())
    return key, cert

def gen_intermediate():
    db = json.loads(DB_FILE.read_text())
    root_key, root_cert = load_root()
    key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, u"BR"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"MiniICP"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, u"INTERMEDIARIA"),
        x509.NameAttribute(NameOID.COMMON_NAME, u"MiniICP Intermediate CA"),
    ])
    csr = x509.CertificateSigningRequestBuilder().subject_name(subject).sign(key, hashes.SHA256())
    save_pem(BASE / "ca-intermediaria" / "csr" / "intermediate.csr.pem", csr.public_bytes(serialization.Encoding.PEM))

    cert = x509.CertificateBuilder()\
        .subject_name(subject).issuer_name(root_cert.subject)\
        .public_key(key.public_key())\
        .serial_number(next_serial(db, "intermediate"))\
        .not_valid_before(datetime.datetime.utcnow() - datetime.timedelta(days=1))\
        .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=1825))\
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)\
        .add_extension(x509.KeyUsage(key_cert_sign=True, crl_sign=True,
                                    digital_signature=False, content_commitment=False,
                                    key_encipherment=False, data_encipherment=False,
                                    key_agreement=False, encipher_only=False, decipher_only=False),
                       critical=True)\
        .sign(private_key=root_key, algorithm=hashes.SHA256())

    save_pem(BASE / "ca-intermediaria" / "private" / "intermediate.key.pem",
             key.private_bytes(encoding=serialization.Encoding.PEM,
                               format=serialization.PrivateFormat.TraditionalOpenSSL,
                               encryption_algorithm=serialization.NoEncryption()))
    save_pem(BASE / "ca-intermediaria" / "certs" / "intermediate.crt.pem",
             cert.public_bytes(serialization.Encoding.PEM))
    # chain: intermediate + root
    save_pem(BASE / "ca-intermediaria" / "certs" / "chain.pem",
             cert.public_bytes(serialization.Encoding.PEM) + root_cert.public_bytes(serialization.Encoding.PEM))
    print("CA Intermediária gerada e assinada pela RAIZ.")

if __name__ == "__main__":
    gen_intermediate()
