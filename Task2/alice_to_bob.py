import os
import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives import serialization, hashes, padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

PUB_FILE = "rsa_public.pem"
PRIV_FILE = "rsa_private.pem"


def generate_rsa_for_bob():
    if os.path.exists(PUB_FILE) and os.path.exists(PRIV_FILE):
        return

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    with open(PRIV_FILE, "wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    with open(PUB_FILE, "wb") as f:
        f.write(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )


def aes_encrypt_file(in_path, out_path, key, iv):
    with open(in_path, "rb") as f:
        data = f.read()

    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    with open(out_path, "wb") as f:
        f.write(iv + ciphertext)


def aes_decrypt_file(in_path, out_path, key):
    with open(in_path, "rb") as f:
        data = f.read()
    iv, ciphertext = data[:16], data[16:]

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded_plain = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = sym_padding.PKCS7(128).unpadder()
    plain = unpadder.update(padded_plain) + unpadder.finalize()

    with open(out_path, "wb") as f:
        f.write(plain)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    generate_rsa_for_bob()

    original = "alice_message.txt"
    enc_file = "encrypted_file.bin"
    dec_file = "decrypted_message.txt"

    original_hash = sha256(original)
    print("Original SHA-256:", original_hash)

    aes_key = os.urandom(32)
    iv = os.urandom(16)

    aes_encrypt_file(original, enc_file, aes_key, iv)

    with open(PUB_FILE, "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())
    enc_aes_key = public_key.encrypt(
        aes_key,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    with open("aes_key_encrypted.bin", "wb") as f:
        f.write(enc_aes_key)

    with open(PRIV_FILE, "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)

    with open("aes_key_encrypted.bin", "rb") as f:
        enc_key = f.read()

    dec_aes_key = private_key.decrypt(
        enc_key,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    aes_decrypt_file(enc_file, dec_file, dec_aes_key)

    decrypted_hash = sha256(dec_file)
    print("Decrypted SHA-256:", decrypted_hash)

    if decrypted_hash == original_hash:
        print("Integrity check: PASS")
    else:
        print("Integrity check: FAIL")


if __name__ == "__main__":
    main()

