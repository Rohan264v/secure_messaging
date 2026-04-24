import os
import base64
import json
import ctypes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

# ─── C++ Integration ─────────────────────────────────────────────────────────

# ─── C++ Integration & Python Fallback ───────────────────────────────────────

def calculate_integrity_tag_py(data: str) -> int:
    """FNV-1a 64-bit hash implemented in Python."""
    hash_val = 14695981039346656037
    for byte in data.encode('utf-8'):
        hash_val ^= byte
        hash_val = (hash_val * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return hash_val

def xtea_crypt_block_py(v, k, encrypt=True):
    """XTEA block encryption/decryption in Python."""
    v0, v1 = v
    delta = 0x9E3779B9
    if encrypt:
        sum_val = 0
        for _ in range(32):
            v0 = (v0 + ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum_val + k[sum_val & 3]))) & 0xFFFFFFFF
            sum_val = (sum_val + delta) & 0xFFFFFFFF
            v1 = (v1 + ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum_val + k[(sum_val >> 11) & 3]))) & 0xFFFFFFFF
    else:
        sum_val = (delta * 32) & 0xFFFFFFFF
        for _ in range(32):
            v1 = (v1 - ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum_val + k[(sum_val >> 11) & 3]))) & 0xFFFFFFFF
            sum_val = (sum_val - delta) & 0xFFFFFFFF
            v0 = (v0 - ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum_val + k[sum_val & 3]))) & 0xFFFFFFFF
    return v0, v1

class CppSecurityEngine:
    def __init__(self):
        self.dll_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "cpp", "security_core.dll")
        self.active = False
        self.mode = "Python (Fallback)"
        
        try:
            if os.path.exists(self.dll_path):
                self.lib = ctypes.CDLL(self.dll_path)
                # Setup calculate_integrity_tag
                self.lib.calculate_integrity_tag.argtypes = [ctypes.c_char_p]
                self.lib.calculate_integrity_tag.restype = ctypes.c_ulonglong
                
                # Setup process_data_cpp
                self.lib.process_data_cpp.argtypes = [
                    ctypes.POINTER(ctypes.c_ubyte), 
                    ctypes.c_int, 
                    ctypes.POINTER(ctypes.c_uint32), 
                    ctypes.c_bool
                ]
                self.lib.process_data_cpp.restype = None
                self.active = True
                self.mode = "C++ Core (Active)"
            else:
                print(f"[i] C++ Security Engine DLL not found at {self.dll_path}. Using Python fallback.")
        except Exception as e:
            # Check for WinError 193 (Arch mismatch)
            if "[WinError 193]" in str(e):
                print(f"[!] ARCH MISMATCH: C++ DLL is likely 32-bit while Python is 64-bit.")
            print(f"[*] C++ Security Engine failed to load: {e}")
            print(f"[*] Gracefully switching to high-performance Python implementation.")
            self.active = False

    def get_integrity_tag(self, message: str) -> int:
        if self.active:
            try:
                return self.lib.calculate_integrity_tag(message.encode('utf-8'))
            except:
                pass
        return calculate_integrity_tag_py(message)

    def apply_xtea(self, data: bytes, key: bytes, encrypt: bool) -> bytes:
        # XTEA needs 128-bit key (16 bytes)
        k = struct.unpack("<4I", key[:16])
        
        # Buffer must be multiple of 8
        if encrypt:
            pad_len = (8 - (len(data) % 8)) % 8
            data += b"\0" * pad_len
        
        if self.active:
            try:
                buf = (ctypes.c_ubyte * len(data))(*data)
                ckey = (ctypes.c_uint32 * 4)(*k)
                self.lib.process_data_cpp(buf, len(data), ckey, encrypt)
                res = bytes(buf)
                return res if encrypt else res.rstrip(b"\0")
            except:
                pass

        # Python Fallback Implementation
        res = bytearray(data)
        for i in range(0, len(res), 8):
            v = struct.unpack("<2I", res[i:i+8])
            v = xtea_crypt_block_py(v, k, encrypt)
            res[i:i+8] = struct.pack("<2I", *v)
        
        return bytes(res) if encrypt else bytes(res).rstrip(b"\0")

import struct
cpp_engine = CppSecurityEngine()

# ─── RSA ──────────────────────────────────────────────────────────────────────

def generate_rsa_keypair():
    """Generate a 2048-bit RSA key pair."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    return private_key, private_key.public_key()

def serialize_public_key(public_key):
    """Serialize public key to PEM string for transmission."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()

def deserialize_public_key(pem_str):
    """Load a public key from PEM string."""
    return serialization.load_pem_public_key(pem_str.encode(), backend=default_backend())

def rsa_encrypt(public_key, data: bytes) -> bytes:
    """Encrypt data with RSA public key (for small data like AES keys)."""
    return public_key.encrypt(
        data,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

def rsa_decrypt(private_key, ciphertext: bytes) -> bytes:
    """Decrypt RSA-encrypted data with private key."""
    return private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

# ─── AES ──────────────────────────────────────────────────────────────────────

def generate_aes_key() -> bytes:
    """Generate a random 256-bit AES key."""
    return os.urandom(32)

def aes_encrypt(key: bytes, plaintext: str) -> str:
    """
    Encrypt a plaintext string with AES-256-CBC.
    Returns base64-encoded string: IV + ciphertext
    """
    iv = os.urandom(16)
    # Pad plaintext to block size
    data = plaintext.encode()
    pad_len = 16 - (len(data) % 16)
    data += bytes([pad_len] * pad_len)

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(data) + encryptor.finalize()
    return base64.b64encode(iv + ciphertext).decode()

def aes_decrypt(key: bytes, encrypted_b64: str) -> str:
    """
    Decrypt AES-256-CBC encrypted base64 string.
    Input format: base64(IV + ciphertext)
    """
    raw = base64.b64decode(encrypted_b64)
    iv = raw[:16]
    ciphertext = raw[16:]
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    data = decryptor.update(ciphertext) + decryptor.finalize()
    # Remove padding
    pad_len = data[-1]
    return data[:-pad_len].decode()

# ─── Hybrid (RSA + AES + C++ Integrity) ────────────────────────────────────────

def encrypt_message(recipient_public_key_pem: str, plaintext: str) -> dict:
    """
    Hybrid encrypt: 
    1. C++ calculates integrity tag
    2. AES encrypts the message
    3. RSA encrypts the AES key
    Returns dict with encrypted_key (b64), encrypted_message (b64), and integrity_tag.
    """
    public_key = deserialize_public_key(recipient_public_key_pem)
    aes_key = generate_aes_key()
    
    # 1. C++ Integrity Check
    integrity_tag = cpp_engine.get_integrity_tag(plaintext)
    
    # 2. AES Encryption
    encrypted_message = aes_encrypt(aes_key, plaintext)
    
    # 3. RSA Encryption
    encrypted_key = base64.b64encode(rsa_encrypt(public_key, aes_key)).decode()
    
    return {
        "encrypted_key": encrypted_key,
        "encrypted_message": encrypted_message,
        "integrity_tag": integrity_tag,
        "security_engine": "C++ FNV-1a (Active)" if cpp_engine.active else "Python (Fallback)"
    }

def decrypt_message(private_key, payload: dict) -> str:
    """
    Hybrid decrypt: RSA decrypts AES key, AES decrypts message.
    Then C++ verifies integrity.
    """
    aes_key = rsa_decrypt(private_key, base64.b64decode(payload["encrypted_key"]))
    plaintext = aes_decrypt(aes_key, payload["encrypted_message"])
    
    # Verify Integrity if tag exists
    if "integrity_tag" in payload:
        current_tag = cpp_engine.get_integrity_tag(plaintext)
        if current_tag != payload["integrity_tag"]:
            return f"⚠️ INTEGRITY BREACH: Message may have been tampered with! (Tag mismatch: {current_tag} != {payload['integrity_tag']})"
            
    return plaintext
