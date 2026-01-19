import random
import hashlib


# --- 1. Криптографічне ядро (RSA + Big Integers) ---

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
    return None


def is_prime_mr(n, k=40):
    """Тест Міллера-Рабіна на простоту числа"""
    if n == 2: return True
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


def generate_large_prime(bits=256):
    """Генерація великого простого числа заданої бітності"""
    while True:
        num = random.getrandbits(bits)
        num |= (1 << (bits - 1)) | 1
        if is_prime_mr(num):
            return num


def generate_keypair(p, q):
    n = p * q
    phi = (p - 1) * (q - 1)
    while True:
        e = random.randrange(65537, phi)
        if gcd(e, phi) == 1:
            break
    d = multiplicative_inverse(e, phi)
    return ((e, n), (d, n))


def encrypt_rsa(message, key):
    exp, n = key
    if isinstance(message, int):
        if message >= n:
            raise ValueError(f"Message too large! Msg: {message.bit_length()}b, Mod: {n.bit_length()}b")
        return pow(message, exp, n)
    raise ValueError("Message must be an integer")


def decrypt_rsa(ciphertext, key):
    exp, n = key
    return pow(ciphertext, exp, n)


def blind_message(message, pub_key):
    e, n = pub_key
    while True:
        r = random.randrange(2, n)
        if gcd(r, n) == 1:
            break
    blinded_msg = (message * pow(r, e, n)) % n
    return blinded_msg, r


def unblind_signature(blinded_sig, r, pub_key):
    e, n = pub_key
    r_inv = multiplicative_inverse(r, n)
    signature = (blinded_sig * r_inv) % n
    return signature


def verify_signature(message, signature, pub_key):
    e, n = pub_key
    check = pow(signature, e, n)
    return check == message


def string_to_int(s):
    return int.from_bytes(s.encode('utf-8'), 'big')


def int_to_string(i):
    try:
        length = (i.bit_length() + 7) // 8
        return i.to_bytes(length, 'big').decode('utf-8')
    except Exception:
        return None


# --- 2. Сутності системи ---

class LEC:
    """Low-level Election Commission"""

    def __init__(self, name, cec_public_key, mec_parent):
        self.name = name
        self.cec_public_key = cec_public_key
        self.mec_parent = mec_parent

    def receive_part(self, part_data):
        part_val = part_data['part_val']
        signature = part_data['signature']

        if verify_signature(part_val, signature, self.cec_public_key):
            self.mec_parent.receive_from_lec(part_data, self.name)
            return True
        else:
            print(f"[{self.name}] ПОМИЛКА! Невірний підпис!")
            return False


class MEC:
    """Medium-level Election Commission"""

    def __init__(self, name, p, q, cec_ref):
        self.name = name
        self.public_key, self.private_key = generate_keypair(p, q)
        self.cec = cec_ref
        self.buffer = {}
        self.decrypted_votes = []

    def receive_from_lec(self, part_data, lec_name):
        pair_id = part_data['pair_id']
        if pair_id not in self.buffer:
            self.buffer[pair_id] = {}
        if lec_name in self.buffer[pair_id]:
            return

        self.buffer[pair_id][lec_name] = part_data

        if len(self.buffer[pair_id]) == 2:
            self.combine_and_decrypt(pair_id)

    def combine_and_decrypt(self, pair_id):
        parts = list(self.buffer[pair_id].values())
        p1 = next((p for p in parts if p['index'] == 0), None)
        p2 = next((p for p in parts if p['index'] == 1), None)
        if not p1 or not p2: return
        s1 = str(p1['part_val'])
        s2 = str(p2['part_val'])
        full_str = s1 + s2
        encrypted_val = int(full_str)
        try:
            decrypted_int = decrypt_rsa(encrypted_val, self.private_key)
            decrypted_str = int_to_string(decrypted_int)

            if decrypted_str and ":" in decrypted_str:
                print(f"[{self.name}] УСПІХ: Голос розшифровано -> {decrypted_str}")
                self.decrypted_votes.append(decrypted_str)
            else:
                print(f"[{self.name}] ПОМИЛКА: Невірний формат або сміття: {decrypted_str}")
        except Exception as e:
            print(f"[{self.name}] КРИТИЧНА ПОМИЛКА: {e}")
    def send_results_to_cec(self):
        print(f"[{self.name}] Передача {len(self.decrypted_votes)} голосів до ЦВК...")
        self.cec.aggregate_results(self.decrypted_votes)
        self.decrypted_votes = []


class CEC:
    """Central Election Commission"""

    def __init__(self, p, q):
        self.public_key, self.private_key = generate_keypair(p, q)
        self.registered_voters = set()
        self.issued_signatures = set()
        self.final_votes = {}
        self.voter_map = {}
        self.double_voting_log = []

    def register_voter(self, name):
        self.registered_voters.add(name)

    def blind_sign_request(self, voter_name, blinded_pairs, voter_obj, mec_public_keys):
        if voter_name not in self.registered_voters: return None
        if voter_name in self.issued_signatures: return None
        indices = list(range(10))
        check_indices = random.sample(indices, 9)
        sign_index = [i for i in indices if i not in check_indices][0]
        revealed_data = voter_obj.reveal_data(check_indices)
        for i, data in enumerate(revealed_data):
            orig_content = data['content']
            r_factors = data['r_factors']
            mec_pk = data['mec_pk']
            if mec_pk not in mec_public_keys: return None
            encrypted_int = encrypt_rsa(string_to_int(orig_content), mec_pk)
            enc_str = str(encrypted_int)
            mid = len(enc_str) // 2
            if mid == 0: mid = 1
            p1_int = int(enc_str[:mid])
            p2_int = int(enc_str[mid:])
            req_pair = blinded_pairs[check_indices[i]]
            c1 = (p1_int * pow(r_factors[0], self.public_key[0], self.public_key[1])) % self.public_key[1]
            c2 = (p2_int * pow(r_factors[1], self.public_key[0], self.public_key[1])) % self.public_key[1]
            if c1 != req_pair[0]['blinded'] or c2 != req_pair[1]['blinded']:
                print(f"[ЦВК] ШАХРАЙСТВО виявлено при перевірці!")
                return None
        target_pair = blinded_pairs[sign_index]
        sig1 = pow(target_pair[0]['blinded'], self.private_key[0], self.private_key[1])
        sig2 = pow(target_pair[1]['blinded'], self.private_key[0], self.private_key[1])
        self.issued_signatures.add(voter_name)
        return [{'signature': sig1, 'index': 0}, {'signature': sig2, 'index': 1}], sign_index

    def aggregate_results(self, votes_list):
        for v_str in votes_list:
            try:
                vid, candidate = v_str.split(":")
                if vid in self.voter_map:
                    print(f"[ЦВК] АЛАРМ: ID {vid} вже голосував! Відхилено.")
                    self.double_voting_log.append(vid)
                    continue

                self.voter_map[vid] = candidate
                if candidate not in self.final_votes:
                    self.final_votes[candidate] = 0
                self.final_votes[candidate] += 1
            except:
                pass

    def publish_results(self):
        print("\n=== ОСТАТОЧНІ РЕЗУЛЬТАТИ (ЦВК) ===")
        for c, v in self.final_votes.items():
            print(f"Кандидат {c}: {v} голосів")
        print("--- Таблиця ID -> Голос ---")
        for vid, cand in self.voter_map.items():
            print(f"ID: {vid} | Vote: {cand}")


class Voter:
    def __init__(self, name, assigned_mec, assigned_lecs):
        self.name = name
        self.mec = assigned_mec
        self.lecs = assigned_lecs
        self.id_num = random.randint(100000, 999999)
        self.ballot_pairs = []
        self.r_factors_list = []
        self.signed_pair = None

    def generate_and_blind(self, candidate, cec_pub_key, cheat=False):
        print(f"[{self.name}] Генерує бюлетені...")
        self.ballot_pairs = []
        self.r_factors_list = []

        for i in range(10):
            use_id = self.id_num
            if cheat and i == 9: use_id = 999999

            content = f"{use_id}:{candidate}"
            self.r_factors_list.append({'content': content, 'r': []})

            msg_int = string_to_int(content)
            enc_int = encrypt_rsa(msg_int, self.mec.public_key)
            enc_str = str(enc_int)
            mid = len(enc_str) // 2
            if mid == 0: mid = 1
            parts = [int(enc_str[:mid]), int(enc_str[mid:])]

            pair_blinded = []
            for idx, part_val in enumerate(parts):
                b_val, r = blind_message(part_val, cec_pub_key)
                pair_blinded.append({'blinded': b_val, 'index': idx})
                self.r_factors_list[-1]['r'].append(r)
            self.ballot_pairs.append(pair_blinded)
        return self.ballot_pairs

    def reveal_data(self, indices):
        data = []
        for i in indices:
            data.append({
                'content': self.r_factors_list[i]['content'],
                'r_factors': self.r_factors_list[i]['r'],
                'mec_pk': self.mec.public_key
            })
        return data

    def save_signature(self, signed_data, index, cec_pub_key):
        r_list = self.r_factors_list[index]['r']
        sig1 = unblind_signature(signed_data[0]['signature'], r_list[0], cec_pub_key)
        sig2 = unblind_signature(signed_data[1]['signature'], r_list[1], cec_pub_key)

        # Локальна перевірка підпису перед використанням
        content = self.r_factors_list[index]['content']
        enc_int = encrypt_rsa(string_to_int(content), self.mec.public_key)
        enc_str = str(enc_int)
        mid = len(enc_str) // 2
        p1 = int(enc_str[:mid])
        if not verify_signature(p1, sig1, cec_pub_key):
            print(f"[{self.name}] КРИТИЧНО: Підпис ЦВК невалідний!")
            return

        self.signed_pair = [{'part_val': p1, 'signature': sig1, 'index': 0},
                            {'part_val': int(enc_str[mid:]), 'signature': sig2, 'index': 1}]

    def cast_vote(self):
        if not self.signed_pair: return
        pair_id = hashlib.md5(str(random.random()).encode()).hexdigest()[:8]
        pkg1 = self.signed_pair[0].copy();
        pkg1['pair_id'] = pair_id
        pkg2 = self.signed_pair[1].copy();
        pkg2['pair_id'] = pair_id
        self.lecs[0].receive_part(pkg1)
        self.lecs[1].receive_part(pkg2)


# --- 4. Main ---
def main():
    print("=== Лабораторна робота №6: Е-голосування (Fixed) ===")
    print("--- Генерація ключів (зачекайте)... ---")

    # Використовуємо 256 біт для надійності
    cec_p = generate_large_prime(256);
    cec_q = generate_large_prime(256)
    cec = CEC(p=cec_p, q=cec_q)
    print(f"[ЦВК] Ключ готовий.")

    mec1 = MEC("MEC_1", generate_large_prime(256), generate_large_prime(256), cec)
    mec2 = MEC("MEC_2", generate_large_prime(256), generate_large_prime(256), cec)
    print("[MEC] Ключі готові.")

    lec1 = LEC("LEC_1", cec.public_key, mec1);
    lec2 = LEC("LEC_2", cec.public_key, mec1)
    lec3 = LEC("LEC_3", cec.public_key, mec2);
    lec4 = LEC("LEC_4", cec.public_key, mec2)

    voters = [Voter("Voter1", mec1, [lec1, lec2]), Voter("Voter2", mec1, [lec1, lec2]),
              Voter("Voter3", mec2, [lec3, lec4]), Voter("Voter4", mec2, [lec3, lec4])]

    print("\n--- Реєстрація ---")
    for v in voters: cec.register_voter(v.name)

    print("\n--- Етап 1: Отримання сліпих підписів ---")
    valid_mec = [mec1.public_key, mec2.public_key]
    for v in voters:
        blind_req = v.generate_and_blind(random.choice(["Candidate_A", "Candidate_B"]), cec.public_key)
        resp = cec.blind_sign_request(v.name, blind_req, v, valid_mec)
        if resp: v.save_signature(resp[0], resp[1], cec.public_key)

    print("\n>>> ТЕСТ: Voter5 (Шахрай) намагається змінити бюлетень")
    v_cheat = Voter("Voter5_Cheat", mec1, [lec1, lec2])
    cec.register_voter(v_cheat.name)
    blind_req = v_cheat.generate_and_blind("Candidate_A", cec.public_key)
    resp = cec.blind_sign_request(v_cheat.name, blind_req, v_cheat, valid_mec)
    if resp:
        v_cheat.save_signature(resp[0], resp[1], cec.public_key)
        if v_cheat.signed_pair:
            print("[Cheat] Зміна цифрового підпису...")
            v_cheat.signed_pair[0]['signature'] = (v_cheat.signed_pair[0]['signature'] + 1) % cec.public_key[1]
            v_cheat.cast_vote()

    print("\n--- Етап 2: Голосування (Чесні виборці) ---")
    for v in voters: v.cast_vote()

    print("\n--- Етап 3: Підрахунок (MEC -> CEC) ---")
    mec1.send_results_to_cec();
    mec2.send_results_to_cec()
    cec.publish_results()

    print("\n>>> ТЕСТ: Voter1 намагається проголосувати вдруге (Replay Attack)")
    voters[0].cast_vote()
    print("\n>>> ТЕСТ: Voter1 створює нову транзакцію (Man-in-the-Middle replay)")
    if voters[0].signed_pair:
        pkg1 = voters[0].signed_pair[0].copy();
        pkg1['pair_id'] = "new_tx_id_replay"
        pkg2 = voters[0].signed_pair[1].copy();
        pkg2['pair_id'] = "new_tx_id_replay"
        lec1.receive_part(pkg1);
        lec2.receive_part(pkg2)
        mec1.send_results_to_cec()
    cec.publish_results()


if __name__ == "__main__":
    main()