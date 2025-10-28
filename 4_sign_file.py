# 4_sign_file.py
import sys
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

if len(sys.argv) != 4:
    print("Uso: python 4_sign_file.py <arquivo> <chave_privada.pem> <saida.sig>")
    sys.exit(1)

file_path, key_path, out_sig = sys.argv[1], sys.argv[2], sys.argv[3]
data = open(file_path, "rb").read()
key = serialization.load_pem_private_key(open(key_path,"rb").read(), password=None)
signature = key.sign(data, padding.PKCS1v15(), hashes.SHA256())
open(out_sig, "wb").write(signature)
print("Assinatura criada em", out_sig)
