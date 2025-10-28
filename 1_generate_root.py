# 1_generate_root.py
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
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    print("Wrote:", path)

def init_db():
    if not DB_FILE.exists() or DB_FILE.read_text().strip() == "":
        db = {"raiz": {"serial": 1000, "revoked": []}, "intermediate": {"serial":2000, "revoked": []}}
        DB_FILE.write_text(json.dumps(db, indent=2))
        print("Inicializado ca_db.json")
    else:
        print("ca_db.json já existe")

def next_serial(db, ca_name):
    s = db[ca_name]["serial"]
    db[ca_name]["serial"] = s + 1
    DB_FILE.write_text(json.dumps(db, indent=2))
    return s

def gen_root():
    db = json.loads(DB_FILE.read_text())
    key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, u"BR"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, u"TO"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, u"Palmas"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"MiniICP"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, u"RAIZ"),
        x509.NameAttribute(NameOID.COMMON_NAME, u"MiniICP Root CA"),
    ])
    cert = x509.CertificateBuilder()\
        .subject_name(subject).issuer_name(issuer)\
        .public_key(key.public_key())\
        .serial_number(next_serial(db, "raiz"))\
        .not_valid_before(datetime.datetime.utcnow() - datetime.timedelta(days=1))\
        .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=3650))\
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)\
        .add_extension(x509.KeyUsage(key_cert_sign=True, crl_sign=True,
                                    digital_signature=False, content_commitment=False,
                                    key_encipherment=False, data_encipherment=False,
                                    key_agreement=False, encipher_only=False, decipher_only=False),
                       critical=True)\
        .sign(private_key=key, algorithm=hashes.SHA256())

    save_pem(BASE / "raiz-ca" / "private" / "rootCA.key.pem",
             key.private_bytes(encoding=serialization.Encoding.PEM,
                               format=serialization.PrivateFormat.TraditionalOpenSSL,
                               encryption_algorithm=serialization.NoEncryption()))
    save_pem(BASE / "raiz-ca" / "certs" / "rootCA.crt.pem",
             cert.public_bytes(serialization.Encoding.PEM))
    print("CA Raiz gerada com sucesso.")

if __name__ == "__main__":
    init_db()
    gen_root()
