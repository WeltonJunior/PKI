# 5_verify_signature_and_chain.py
import sys
from datetime import datetime, timezone
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography import x509
from asn1crypto import pem, x509 as asn1_x509
from certvalidator import CertificateValidator, ValidationContext

if len(sys.argv) != 5:
    print("Uso: python 5_verify_signature_and_chain.py <arquivo> <assinatura> <cert_usuario.pem> <chain.pem>")
    sys.exit(1)

file_path, sig_path, user_cert_pem, chain_pem = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
data = open(file_path,"rb").read()
sig = open(sig_path,"rb").read()

# 1) Verifica assinatura
user_cert = x509.load_pem_x509_certificate(open(user_cert_pem,"rb").read())
pubkey = user_cert.public_key()
try:
    pubkey.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
    print("Assinatura: OK")
except Exception as e:
    print("Assinatura: INVÁLIDA ->", e)
    sys.exit(2)

# 2) Valida cadeia
chain_bytes = open(chain_pem,"rb").read()
asns = []
for type_name, headers, der_bytes in pem.unarmor(chain_bytes, multiple=True):
    asns.append(asn1_x509.Certificate.load(der_bytes))

if len(asns) < 1:
    print("Chain inválida")
    sys.exit(3)

trust_root = [asns[-1]]       # raiz = último da chain
intermediates = asns[:-1]     # intermediários = demais
user_der = pem.unarmor(open(user_cert_pem,"rb").read())[2]
user_asn = asn1_x509.Certificate.load(user_der)

# ✅ usar datetime com timezone (UTC)
context = ValidationContext(
    trust_roots=trust_root,
    moment=datetime.now(timezone.utc),
    allow_fetching=False
)

validator = CertificateValidator(user_asn, intermediate_certs=intermediates, validation_context=context)
try:
    validator.validate_usage(set())
    print("Validação da cadeia: OK (certificado confiável até a raiz)")
    sys.exit(0)
except Exception as e:
    print("Validação da cadeia: FALHOU ->", e)
    sys.exit(4)
