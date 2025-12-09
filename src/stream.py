import hashlib


class RC4:
    def __init__(self, key, iv):
        self.S = list(range(256))
        self.i = 0
        self.j = 0
        self._key_scheduling(key, iv)

    def _key_scheduling(self, key, iv):
        combined_key = key + iv
        j = 0

        for i in range(256):
            j = (j + self.S[i] + combined_key[i % len(combined_key)]) % 256
            self.S[i], self.S[j] = self.S[j], self.S[i]

    def generate_keystream(self, length):
        keystream = bytearray()
        for _ in range(length):
            self.i = (self.i + 1) % 256
            self.j = (self.j + self.S[self.i]) % 256

            self.S[self.i], self.S[self.j] = self.S[self.j], self.S[self.i]

            k = self.S[(self.S[self.i] + self.S[self.j]) % 256]
            keystream.append(k)

        return bytes(keystream)


def password_to_key(password, key_length=32):
    key_hash = hashlib.sha256(password.encode()).digest()

    if len(key_hash) >= key_length:
        return key_hash[:key_length]
    else:
        salt = b'stego_salt'
        return hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 100000, key_length)


def rc4_encrypt_decrypt(data, key, iv):
    rc4 = RC4(key, iv)
    keystream = rc4.generate_keystream(len(data))

    result = bytearray()
    for i in range(len(data)):
        result.append(data[i] ^ keystream[i])

    return bytes(result)