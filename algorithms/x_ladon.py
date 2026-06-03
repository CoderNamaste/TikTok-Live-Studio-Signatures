import base64
import struct
import hashlib
from Crypto.Cipher import AES


class MSVCRand:
    def __init__(self):
        self._seed = 0

    def srand(self, seed: int):
        self._seed = seed & 0xFFFFFFFF

    def rand(self) -> int:
        self._seed = (self._seed * 214013 + 2531011) & 0xFFFFFFFF
        return (self._seed >> 16) & 0x7FFF


class Xladon:
    def __init__(self, app_id: str):
        self.app_id = app_id

    # Internal helpers

    @staticmethod
    def _pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
        pad_len = block_size - (len(data) % block_size)
        return data + bytes([pad_len] * pad_len)

    @staticmethod
    def _pkcs7_unpad(data: bytes) -> bytes:
        return data[:-data[-1]]

    @staticmethod
    def _derive_key_iv(
        counter_bytes: bytes,
        app_id: str
    ) -> tuple[bytes, bytes]:
        md5_digest = hashlib.md5(
            counter_bytes + str(app_id).encode()
        ).hexdigest()
        aes_key = md5_digest[:16].encode()
        aes_iv = md5_digest[16:].encode()
        return aes_key, aes_iv

    @staticmethod
    def _generate_counter(timestamp: int) -> bytes:
        rng = MSVCRand()
        rng.srand(timestamp)
        rng.rand()
        rng.srand(timestamp)
        r1 = rng.rand()
        return r1.to_bytes(4, byteorder="little")

    # Public API

    def generate(self, timestamp: int, license_id: str) -> str:
        counter = self._generate_counter(timestamp)

        aes_key, aes_iv = self._derive_key_iv(counter, self.app_id)

        plaintext = f"{timestamp}-{license_id}-{self.app_id}".encode()
        padded = self._pkcs7_pad(plaintext)

        cipher = AES.new(aes_key, AES.MODE_CBC, iv=aes_iv)
        ciphertext = cipher.encrypt(padded)

        return base64.b64encode(counter + ciphertext).decode()

    def decrypt(self, token: str) -> dict:
        raw = base64.b64decode(token)

        # original logic preserved
        counter_short = struct.unpack("<H", raw[:2])[0]
        counter_bytes = struct.pack("<I", counter_short)

        aes_key, aes_iv = self._derive_key_iv(counter_bytes, self.app_id)

        cipher = AES.new(aes_key, AES.MODE_CBC, iv=aes_iv)
        plaintext_padded = cipher.decrypt(raw[4:])
        plaintext = self._pkcs7_unpad(plaintext_padded).decode()

        ts, license_id, aid = plaintext.split("-")

        return {
            "counter": counter_short,
            "timestamp": int(ts),
            "licenseId": license_id,
            "app_id": aid,
            "plaintext": plaintext,
        }


if __name__ == "__main__":

    APP_ID = "8311"
    LICENSE_ID = "1877999593"

    xl = Xladon(APP_ID)

    # Decrypt existing token
    original = "7U0AAGj+PlER96j+oqqMlkYu0zy6MaMFruc7YD9HE4jum8kI"
    print("Decrypt:", xl.decrypt(original))

    # Generate & verify
    now = 1776569600
    fresh = xl.generate(now, LICENSE_ID)
    print("Fresh:", fresh)
    print("Verify:", xl.decrypt(fresh))