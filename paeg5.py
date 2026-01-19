import random
import hashlib
import json
import base64
import sys
import os

sys.setrecursionlimit(3000)

def gcd(a, b):
    while b != 0:
        a, b = b, a % b
    return a


def multiplicative_inverse(e, phi):
    d = 0
    x1 = 0
    x2 = 1
    y1 = 1
    temp_phi = phi

    while e > 0:
        temp1 = temp_phi // e
        temp2 = temp_phi - temp1 * e
        temp_phi = e
        e = temp2

        x = x2 - temp1 * x1
        y = d - temp1 * y1

        x2 = x1
        x1 = x
        d = y1
        y1 = y

    if temp_phi == 1:
        return d + phi


def is_prime_miller_rabin(n, k=5):
    if n == 2 or n == 3: return True
    if n % 2 == 0 or n < 2: return False

    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_keypair(bit_length=1024):
    def get_prime(n_bits):
        while True:
            p = random.getrandbits(n_bits)
            if p % 2 == 0: p += 1
            if is_prime_miller_rabin(p):
                return p

    p = get_prime(bit_length // 2)
    q = get_prime(bit_length // 2)
    while p == q:
        q = get_prime(bit_length // 2)

    n = p * q
    phi = (p - 1) * (q - 1)

    e = 65537
    g = gcd(e, phi)
    while g != 1:
        e = random.randrange(3, phi, 2)
        g = gcd(e, phi)

    d = multiplicative_inverse(e, phi)
    return ((e, n), (d, n))


def encrypt_rsa_int(message_int, public_key):
    """Шифрує ціле число через RSA."""
    e, n = public_key
    if message_int >= n:
        raise ValueError(
            f"Помилка RSA: Повідомлення ({message_int.bit_length()} біт) більше за модуль ключа ({n.bit_length()} біт)!")
    return pow(message_int, e, n)


def decrypt_rsa_int(c_int, private_key):
    """Розшифровує ціле число через RSA."""
    d, n = private_key
    return pow(c_int, d, n)

def sign_data(data_bytes, private_key):
    d, n = private_key
    h = hashlib.sha256(data_bytes).digest()
    h_int = int.from_bytes(h, byteorder='big')
    signature = pow(h_int, d, n)
    return signature
def verify_signature(data_bytes, signature, public_key):
    e, n = public_key
    h = hashlib.sha256(data_bytes).digest()
    h_int = int.from_bytes(h, byteorder='big')
    hash_from_sig = pow(signature, e, n)
    return h_int == hash_from_sig

def xor_cipher(data, key):
    """Простий потоковий шифр (XOR з хешем ключа) для обходу обмежень розміру RSA."""
    keystream = b""
    counter = 0
    while len(keystream) < len(data):
        chunk = hashlib.sha256(key + counter.to_bytes(4, 'big')).digest()
        keystream += chunk
        counter += 1

    return bytes(a ^ b for a, b in zip(data, keystream[:len(data)]))

class Voter:
    def __init__(self, name):
        self.name = name
        self.public_key, self.private_key = generate_keypair(1024)
        self.registry = []
        self.my_rp_round1 = f"RP1_{name}_{random.randint(1000, 9999)}"
        self.my_rp_round2 = f"RP2_{name}_{random.randint(1000, 9999)}"
    def set_registry(self, registry):
        self.registry = registry

    def encrypt_onion_layer(self, content_bytes, target_pub_key, add_rp=None):
        payload = {
            "data": base64.b64encode(content_bytes).decode('utf-8')
        }
        if add_rp:
            payload["rp"] = add_rp
        json_bytes = json.dumps(payload).encode('utf-8')
        session_key = os.urandom(32)
        encrypted_data = xor_cipher(json_bytes, session_key)
        session_key_int = int.from_bytes(session_key, 'big')
        encrypted_session_key_int = encrypt_rsa_int(session_key_int, target_pub_key)
        hybrid_package = {
            "k": encrypted_session_key_int,  # Зашифрований ключ (int)
            "d": base64.b64encode(encrypted_data).decode('utf-8')  # Зашифровані дані
        }
        return json.dumps(hybrid_package).encode('utf-8')

    def decrypt_onion_layer(self, hybrid_bytes):
        """Розшифровує гібридний пакет."""
        try:
            package = json.loads(hybrid_bytes.decode('utf-8'))
            encrypted_session_key_int = package["k"]
            session_key_int = decrypt_rsa_int(encrypted_session_key_int, self.private_key)
            byte_len = (session_key_int.bit_length() + 7) // 8
            session_key = session_key_int.to_bytes(max(byte_len, 32), 'big')[-32:]  # Беремо останні 32 байти

            encrypted_data = base64.b64decode(package["d"])
            decrypted_json_bytes = xor_cipher(encrypted_data, session_key)

            return decrypted_json_bytes
        except Exception as e:
            raise e

    def create_ballot(self, vote_str):
        key_map = {n: k for n, k in self.registry}
        chain_names = [r[0] for r in self.registry]

        def build_onion(inner_data_bytes, rp_value):
            current_blob = inner_data_bytes
            reverse_chain = list(reversed(chain_names))

            for key_owner_name in reverse_chain:
                rp_to_add = None
                if key_owner_name == self.name:
                    rp_to_add = rp_value

                pub_k = key_map[key_owner_name]
                current_blob = self.encrypt_onion_layer(current_blob, pub_k, rp_to_add)

            return current_blob

        print(f"[{self.name}] Створення бюлетеня...")
        vote_bytes = vote_str.encode('utf-8')

        r2_onion_bytes = build_onion(vote_bytes, self.my_rp_round2)
        final_ballot_bytes = build_onion(r2_onion_bytes, self.my_rp_round1)

        return final_ballot_bytes

    def sign_batch(self, batch_data):
        dump = json.dumps([b.hex() for b in batch_data]).encode('utf-8')
        return sign_data(dump, self.private_key)

    def verify_previous_signer(self, batch_data, signature, prev_voter_name):
        dump = json.dumps([b.hex() for b in batch_data]).encode('utf-8')
        for name, key in self.registry:
            if name == prev_voter_name:
                return verify_signature(dump, signature, key)
        return False

    def process_mix_layer(self, ballot_list, prev_signature=None, prev_voter_name=None):
        print(f"[{self.name}] Обробка шару (Вхід: {len(ballot_list)})...")
        if prev_signature is not None and prev_voter_name is not None:
            if not self.verify_previous_signer(ballot_list, prev_signature, prev_voter_name):
                print(f"   [ТРИВОГА] {self.name}: Невірний підпис від {prev_voter_name}!")
                return None, None
            print(f"   -> Підпис {prev_voter_name} OK.")

        decrypted_ballots = []
        found_my_rp = False

        for b_bytes in ballot_list:
            try:
                payload_bytes = self.decrypt_onion_layer(b_bytes)
                payload_json = json.loads(payload_bytes.decode('utf-8'))
                next_layer_b64 = payload_json["data"]
                next_layer_bytes = base64.b64decode(next_layer_b64)
                rp = payload_json.get("rp")
                if rp and (rp == self.my_rp_round1 or rp == self.my_rp_round2):
                    found_my_rp = True
                decrypted_ballots.append(next_layer_bytes)
            except Exception:
                pass
        if len(decrypted_ballots) != len(ballot_list):
            print(f"   [ТРИВОГА] {self.name}: Пошкоджені бюлетені (дешифрування не вдалося).")
            return None, None

        if not found_my_rp:
            print(f"   [ТРИВОГА] {self.name}: Мій бюлетень зник!")
            return None, None

        random.shuffle(decrypted_ballots)
        my_sig = self.sign_batch(decrypted_ballots)

        return decrypted_ballots, my_sig

def main():
    print("=== Лаб 5: Децентралізоване Е-голосування (Гібридне RSA) ===\n")

    names = ["VoterA", "VoterB", "VoterC", "VoterD", "VoterE"]
    voters = [Voter(n) for n in names]

    registry = [(v.name, v.public_key) for v in voters]
    for v in voters:
        v.set_registry(registry)

    input_votes = ["Кандидат 1", "Кандидат 2", "Кандидат 1", "Кандидат 2", "Кандидат 1"]
    encrypted_ballots = []

    for i, v in enumerate(voters):
        ballot = v.create_ballot(input_votes[i])
        encrypted_ballots.append(ballot)

    print(f"\n[Етап] Зібрано {len(encrypted_ballots)} бюлетенів.")

    current_batch = encrypted_ballots
    last_sig = None
    last_sender = None

    print("\n--- Раунд 1: Зняття зовнішнього шару ---")
    for v in voters:
        result, sig = v.process_mix_layer(current_batch, last_sig, last_sender)
        if result is None: return
        current_batch = result
        last_sig = sig
        last_sender = v.name

    print("\n--- Раунд 2: Зняття внутрішнього шару ---")
    for v in voters:
        result, sig = v.process_mix_layer(current_batch, last_sig, last_sender)
        if result is None: return
        current_batch = result
        last_sig = sig
        last_sender = v.name

    print("\n--- Підрахунок ---")
    try:
        final_votes = [b.decode('utf-8') for b in current_batch]
        tally = {}
        for vote in final_votes:
            tally[vote] = tally.get(vote, 0) + 1
        print("Результат:", tally)
    except:
        print("Помилка декодування голосів.")

    print("\n=== Тест: Атака (Bit Flip) ===")
    ballots = [v.create_ballot("Test") for v in voters]
    batch, sig = voters[0].process_mix_layer(ballots)

    victim = bytearray(batch[0])
    victim[-5] = (victim[-5] + 1) % 256
    batch[0] = bytes(victim)

    res, s = voters[1].process_mix_layer(batch, sig, "VoterA")
    if res is None:
        print(">>> УСПІХ: Атаку виявлено.")
    else:
        print(">>> ПРОВАЛ: Атаку не помічено.")

    print("\n=== Тест: Видалення ===")
    ballots = [v.create_ballot("Test") for v in voters]
    batch, sig = voters[0].process_mix_layer(ballots)
    batch.pop()
    res, s = voters[1].process_mix_layer(batch, sig, "VoterA")
    if res is None:
        print(">>> УСПІХ: Видалення виявлено.")
    else:
        print(">>> ПРОВАЛ: Видалення не помічено.")


if __name__ == "__main__":
    main()