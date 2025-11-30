import os
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives import serialization, hashes, padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

RSA_PRIVATE_FILE = "rsa_private.pem"
RSA_PUBLIC_FILE = "rsa_public.pem"


def generate_rsa_keys():
    if os.path.exists(RSA_PRIVATE_FILE) and os.path.exists(RSA_PUBLIC_FILE):
        return

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    with open(RSA_PRIVATE_FILE, "wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    with open(RSA_PUBLIC_FILE, "wb") as f:
        f.write(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )


def load_public_key():
    with open(RSA_PUBLIC_FILE, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def load_private_key():
    with open(RSA_PRIVATE_FILE, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def aes_encrypt(plaintext: bytes, key: bytes):
    iv = os.urandom(16)
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    return iv, ciphertext


def aes_decrypt(iv: bytes, ciphertext: bytes, key: bytes):
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded_plain = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = sym_padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded_plain) + unpadder.finalize()
    return plaintext


def main():
    generate_rsa_keys()

    with open("message.txt", "rb") as f:
        message = f.read()

    aes_key = os.urandom(32)

    iv, ciphertext = aes_encrypt(message, aes_key)

    with open("encrypted_message.bin", "wb") as f:
        f.write(iv + ciphertext)

    public_key = load_public_key()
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

    # 3) User A decrypts
    private_key = load_private_key()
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

    with open("encrypted_message.bin", "rb") as f:
        data = f.read()
    iv2, ct2 = data[:16], data[16:]

    decrypted = aes_decrypt(iv2, ct2, dec_aes_key)
    with open("decrypted_message.txt", "wb") as f:
        f.write(decrypted)

    print("Done")


if __name__ == "__main__":
    main()

