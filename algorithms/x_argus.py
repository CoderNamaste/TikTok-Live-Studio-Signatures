import time
from struct import pack
from base64 import b64encode, b64decode
from hashlib import md5
from Crypto.Cipher import Blowfish, AES
from Crypto.Util.Padding import pad
from gmssl import sm3
from blackboxprotobuf import encode_message, decode_message


def get_signkey(aid: int) -> bytes:
    match aid:
        case 8311:
            return b64decode(
                "zZrGN1gkckbGIieg45tTDCYr1qa0zaeFCnVSLjbVFCQ="
            )
        case _:
            raise ValueError(f"Unsupported aid: {aid}")


class MSVCRand:
    def __init__(self):
        self._seed = 0

    def srand(self, seed: int):
        self._seed = seed & 0xFFFFFFFF

    def rand(self) -> int:
        self._seed = (self._seed * 214013 + 2531011) & 0xFFFFFFFF
        return (self._seed >> 16) & 0x7FFF


def sm3_hash(data: bytes) -> bytes:
    return bytes.fromhex(sm3.sm3_hash(list(data)))


def get_random(random_num: int) -> int:
    w8 = random_num >> 16
    second = w8 & 0xFF
    first = (w8 >> 8) & 0xFF
    x8 = (second << 11) | first
    x8 ^= (second >> 5)
    x8 ^= second
    return ~x8 & 0xFFFFFFFF


def first_byte_argus(key: bytes) -> bytes:
    total = 0
    for i in range(32):
        if (i & 1) == 0:
            total = (key[i] ^ (total << 7) ^ (total >> 3)
                     ^ total) & 0xFFFFFFFF
        else:
            total = ((key[i] | (total << 11)) ^ (total >> 5)
                     ^ total ^ 0xFFFFFFFF) & 0xFFFFFFFF
    return bytes([total & 0xFF])


def encrypt_enc_pb(enc_data: bytes, envcode: bytes,
                   xor_array: bytes) -> bytes:
    buf = bytearray(len(enc_data) + 8)
    buf[:8] = envcode
    buf[8:] = enc_data
    buf.reverse()
    for i in range(len(buf)):
        buf[i] ^= xor_array[i % 4]
    return bytes(buf)


class XArgus:
    def __init__(self, config: dict):
        self.config = config
        sign_key = get_signkey(int(config.get("aid", 0)))
        self.sign_key = sign_key
        self.aes_key = md5(sign_key[:16]).digest()
        self.aes_iv = md5(sign_key[16:]).digest()
        self.first_byte = first_byte_argus(sign_key)

    def _build_protobuf(
        self,
        config: dict,
        timestamp: int,
        h0: bytes,
        h1: bytes,
        r1: int
    ) -> bytes:

        proto_dict = {
            "1": 1077940818,
            "2": 2,
            "3": r1 << 1,
            "4": str(config['aid']),
            "5": str(config.get('did', '')),
            "6": str(config['lc_id']),
            "7": str(config['app_ver']),
            "8": str(config['sdk_ver']),
            "9": int(config['sdk_ver_code']) << 1,
            "10": {
                "0": [0, 0, 0, 0]
            },
            "11": 3,
            "12": timestamp << 1,
            "13": h1[:6],
            "14": h0[:6],
            "15": {
                "1": 2
            },
            "17": timestamp << 1,
            "20": b"none",
            "21": 738
        }
        proto_type = {
            '1': {'type': 'int', 'name': ''},
            '2': {'type': 'int', 'name': ''},
            '3': {'type': 'int', 'name': ''},
            '4': {'type': 'bytes', 'name': ''},
            '5': {'type': 'bytes', 'name': ''},
            '6': {'type': 'bytes', 'name': ''},
            '7': {'type': 'bytes', 'name': ''},
            '8': {'type': 'bytes', 'name': ''},
            '9': {'type': 'int', 'name': ''},
            '10': {
                'type': 'message',
                'message_typedef': {'0': {'type': 'int', 'name': ''}},
                'name': ''
            },
            '11': {'type': 'int', 'name': ''},
            '12': {'type': 'int', 'name': ''},
            '13': {'type': 'bytes', 'name': ''},
            '14': {'type': 'bytes', 'name': ''},
            '15': {
                'type': 'message',
                'message_typedef': {'1': {'type': 'int', 'name': ''}},
                'name': ''
            },
            '17': {'type': 'int', 'name': ''},
            '20': {'type': 'bytes', 'name': ''},
            '21': {'type': 'int', 'name': ''}
        }

        proto = encode_message(proto_dict, proto_type)

        return bytes(proto)

    def generate(
        self,
        url_query: str,
        x_ss_stub: str | None = None,
        timestamp: int | None = None
    ) -> str:

        if timestamp is None:
            raise TypeError("timestamp cannot be None")

        rng = MSVCRand()
        rng.srand(timestamp)
        rng.rand()
        rng.srand(timestamp)
        r1 = rng.rand()
        r2 = rng.rand()
        r3 = rng.rand()

        h0 = sm3_hash(url_query.encode())
        h1 = sm3_hash(bytes.fromhex(x_ss_stub) if x_ss_stub else b"")
        h2 = sm3_hash(self.sign_key + pack("<I", r2) + self.sign_key)
        proto = b'\x00' * 8 + self._build_protobuf(
            self.config, timestamp, h0, h1, r1
        )

        bf = Blowfish.new(h2, Blowfish.MODE_CBC, iv=b'\x00' * 8)
        bf_cipher = bf.encrypt(pad(proto, Blowfish.block_size))
        xor_val = get_random(r3)
        xor_arr = pack("<I", xor_val)[::-1]
        body = encrypt_enc_pb(bf_cipher, b'\x00' * 8, xor_arr)
        qword = (
            (3 << 59) | (3 << 52)
            | ((h0[0] & 0x3F) << 46)
            | ((h1[0] & 0x3F) << 40)
            | (1 << 32) | r3
        )
        payload = self.first_byte + pack("<Q", qword) + body + pack(
            "<H", r3 >> 16
        )
        aes = AES.new(self.aes_key, AES.MODE_CBC, self.aes_iv)
        encrypted = aes.encrypt(pad(payload, AES.block_size))
        return b64encode(pack("<H", r2 & 0xFFFF) + encrypted).decode()


if __name__ == "__main__":

    config = {
        "aid": "8311",
        "did": "7607816875636594780",
        "lc_id": "1877999593",
        "sdk_ver_code": 83886115,
        "sdk_ver": "v05.00.00-ov-windows",
        "app_ver": "9.9.9.9"

    }

    xargus = XArgus(config=config)

    token = xargus.generate(
        url_query=(
            "lc_id=1877999593&platform=windows"
            "&device_platform=windows&sdk_ver=v05.00.00-ov-windows"
            "&sdk_ver_code=83886115&aid=8311&sdkid=3019&subaid="
            "&iid=7607874657563827428&did=7607816875636594780"
            "&bd_did=&client_type=inhouse&region_type=ov&mode=2"
            "&app_ver=9.9.9.9&version_code=9.9.9.9"
        ),
        x_ss_stub='99fd53ff8838b0d6e3004289d4d4992b',
        timestamp=1771529600,

    )

    print(f"X-Argus: {token}")
    print(f"Timestamp: {int(time.time())}")