import random
import hashlib
import json

def gcd(a, b):
    while b != 0:
        a, b = b, a % b
    return a


def multiplicative_inverse(e, phi):
    """Розширений алгоритм Евкліда для знаходження d."""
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


def is_prime(num):
    """Перевірка числа на простоту."""
    if num == 2: return True
    if num < 2 or num % 2 == 0: return False
    for n in range(3, int(num ** 0.5) + 2, 2):
        if num % n == 0: return False
    return True


def generate_keypair(p, q):
    if not (is_prime(p) and is_prime(q)):
        raise ValueError("Обидва числа повинні бути простими.")
    elif p == q:
        raise ValueError("p і q не можуть бути однаковими.")

    n = p * q
    phi = (p - 1) * (q - 1)

    e = random.randrange(1, phi)
    g = gcd(e, phi)
    while g != 1:
        e = random.randrange(1, phi)
        g = gcd(e, phi)

    d = multiplicative_inverse(e, phi)
    return ((e, n), (d, n))


def encrypt_rsa(message, public_key):
    e, n = public_key
    if isinstance(message, list):
        return [pow(m, e, n) for m in message]
    return pow(message, e, n)


def decrypt_rsa(ciphertext, private_key):
    d, n = private_key
    if isinstance(ciphertext, list):
        return [pow(c, d, n) for c in ciphertext]
    return pow(ciphertext, d, n)


def sign_message(message_int, private_key):
    d, n = private_key
    return pow(message_int, d, n)


def verify_signature(message_int, signature, public_key):
    e, n = public_key
    return pow(signature, e, n) == message_int


def string_to_int_hash(s):
    return int(hashlib.sha256(s.encode()).hexdigest(), 16) % 100

class Voter:
    def __init__(self, name, p, q):
        self.name = name
        self.public_key, self.private_key = generate_keypair(p, q)
        self.id_num = random.randint(1000, 9999)
        self.registered = False
        self.cvk_public_key = None

    def register(self, cvk):
        self.cvk_public_key = cvk.public_key
        self.registered = True
        print(f"[{self.name}] Зареєстрований. ID: {self.id_num}")

    def split_candidate_id(self, candidate_id):
        factors = []
        for i in range(1, candidate_id + 1):
            if candidate_id % i == 0:
                factors.append(i)
        a = random.choice(factors)
        b = candidate_id // a
        print(f"[{self.name}] Розділив ID {candidate_id} на множники: {a} та {b}")
        return a, b

    def vote(self, candidate_id, vk1, vk2):
        if not self.registered:
            print(f"[{self.name}] ПОМИЛКА: Не зареєстрований!")
            return

        print(f"\n[{self.name}] Голосує за ID кандидата: {candidate_id}")
        part1, part2 = self.split_candidate_id(candidate_id)
        c1 = encrypt_rsa(part1, self.cvk_public_key)
        c2 = encrypt_rsa(part2, self.cvk_public_key)

        def create_package(part_encrypted):
            msg_str = f"{self.id_num}:{part_encrypted}"
            msg_hash = string_to_int_hash(msg_str)
            signature = sign_message(msg_hash, self.private_key)
            return {
                "voter_id": self.id_num,
                "encrypted_part": part_encrypted,
                "signature": signature,
                "voter_pub_key": self.public_key,
                "voter_name_for_debug": self.name
            }
        package1 = create_package(c1)
        package2 = create_package(c2)

        print(f"[{self.name}] Надсилає частину 1 до ВК-1...")
        vk1.receive_data(package1)
        print(f"[{self.name}] Надсилає частину 2 до ВК-2...")
        vk2.receive_data(package2)


class ElectionCommission:
    def __init__(self, name):
        self.name = name
        self.storage = {}

    def receive_data(self, package):
        v_id = package["voter_id"]
        part = package["encrypted_part"]
        sig = package["signature"]
        pub_key = package["voter_pub_key"]
        v_name = package["voter_name_for_debug"]
        msg_str = f"{v_id}:{part}"
        msg_hash = string_to_int_hash(msg_str)

        if not verify_signature(msg_hash, sig, pub_key):
            print(f"[{self.name}] ВІДМОВА: Невірний підпис від {v_name} (ID {v_id})!")
            return
        if v_id in self.storage:
            print(f"[{self.name}] ВІДМОВА: Виборець ID {v_id} вже надіслав бюлетень!")
            return

        self.storage[v_id] = package
        print(f"[{self.name}] Бюлетень від ID {v_id} прийнято і збережено.")

    def publish_data(self):
        """Повертає дані для ЦВК."""
        print(f"[{self.name}] Публікує дані ({len(self.storage)} бюлетенів).")
        return self.storage


class CentralElectionCommission:
    def __init__(self, p, q):
        self.public_key, self.private_key = generate_keypair(p, q)
        print(f"[ЦВК] Ініціалізовано. Публічний ключ: {self.public_key}")

    def tally_votes(self, data_vk1, data_vk2, candidate_map):
        print("\n[ЦВК] Починає підрахунок голосів...")
        results = {c_id: 0 for c_id in candidate_map.keys()}
        corrupted = 0
        all_voters = set(data_vk1.keys()) | set(data_vk2.keys())
        for v_id in all_voters:
            if v_id not in data_vk1 or v_id not in data_vk2:
                print(f"[ЦВК] ПОМИЛКА: Виборець ID {v_id} має бюлетень тільки в одній комісії. Голос анульовано.")
                corrupted += 1
                continue
            pkg1 = data_vk1[v_id]
            pkg2 = data_vk2[v_id]
            c1 = pkg1["encrypted_part"]
            c2 = pkg2["encrypted_part"]
            n = self.public_key[1]
            c_total = (c1 * c2) % n
            print(f"   >>> [Обробка ID {v_id}]: c1={c1}, c2={c2} -> З'єднаний шифротекст={c_total}")
            decrypted_val = decrypt_rsa(c_total, self.private_key)
            print(f"   >>> [Обробка ID {v_id}]: Розшифроване значення (Candidate ID) = {decrypted_val}")

            if decrypted_val in results:
                results[decrypted_val] += 1
                cand_name = candidate_map[decrypted_val]
                print(f"   >>> Голос зараховано за: {cand_name} (ID {decrypted_val})")
            else:
                print(f"   >>> УВАГА: Отримано ID {decrypted_val}, якого немає в списку кандидатів! Голос зіпсовано.")
                corrupted += 1

        print("\n--- Результати Виборів ---")
        for c_id, count in results.items():
            name = candidate_map[c_id]
            print(f"{name} (ID {c_id}): {count}")
        print(f"Зіпсованих/Невалідних: {corrupted}")


# --- TEST SCENARIO ---

def main():
    print("=== Лабораторна робота №4: Розподіл повноважень (Гомоморфне шифрування) ===\n")

    cvk = CentralElectionCommission(p=17, q=19)  # n = 323

    vk1 = ElectionCommission("ВК-1")
    vk2 = ElectionCommission("ВК-2")

    # Кандидати
    candidates = {
        6: "Candidate A",
        10: "Candidate B"
    }
    print(f"[Info] Кандидати: {candidates}")

    voters = [
        Voter("Voter1", 61, 53),
        Voter("Voter2", 67, 71),
        Voter("Voter3", 13, 31),  # n=403
        Voter("Voter4", 41, 43),
        Voter("Voter5", 47, 59)
    ]

    for v in voters:
        v.register(cvk)

    print("\n--- Етап голосування ---\n")

    # Чесне голосування
    voters[0].vote(6, vk1, vk2)  # Voter1 -> A
    voters[1].vote(10, vk1, vk2)  # Voter2 -> B
    voters[2].vote(6, vk1, vk2)  # Voter3 -> A

    print("\n--- TEST CASE A: Перевірка ЕЦП у ВК ---")
    # Симулюємо атаку
    print(">>> Атака: Спроба надіслати фейковий пакет до ВК-1")
    fake_package = {
        "voter_id": voters[3].id_num,
        "encrypted_part": 123,
        "signature": 999999,
        "voter_pub_key": voters[3].public_key,
        "voter_name_for_debug": "Attacker(fake Voter4)"
    }
    vk1.receive_data(fake_package)

    # Voter4 голосує чесно
    print(">>> Voter4 голосує чесно після невдалої атаки хакера")
    voters[3].vote(10, vk1, vk2)  # Voter4 -> B

    print("\n--- TEST CASE B: Підміна частини бюлетеня (Tampering) ---")
    voters[4].vote(6, vk1, vk2)

    print(">>> ВК-1 намагається підробити голос Voter5...")
    v5_id = voters[4].id_num

    if v5_id in vk1.storage:
        original_pkg = vk1.storage[v5_id]

        fake_c = encrypt_rsa(5, cvk.public_key)
        vk1.storage[v5_id]["encrypted_part"] = fake_c
        print(f">>> ВК-1 замінила частину бюлетеня Voter5 на шифротекст числа 5.")
    else:
        print(f"ПОМИЛКА ТЕСТУ: Бюлетень Voter5 (ID {v5_id}) не знайдено у ВК-1. Можливо підпис не пройшов перевірку.")

    print("\n--- Етап підрахунку (ЦВК) ---\n")

    data1 = vk1.publish_data()
    data2 = vk2.publish_data()

    cvk.tally_votes(data1, data2, candidates)


if __name__ == "__main__":
    main()