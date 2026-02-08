from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

# ✅ Step 1: Generate Private Key
private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)

# ✅ Save Private Key as PEM file
with open("keys/private_key.pem", "wb") as f:
    f.write(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
    )

# ✅ Step 2: Generate Public Key from private key
public_key = private_key.public_key()

# ✅ Save Public Key as PEM file
with open("keys/public_key.pem", "wb") as f:
    f.write(
        public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )

print("✅ RSA Public & Private Keys Created Successfully!")
