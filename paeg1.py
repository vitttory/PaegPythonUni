import random
import hashlib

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

def is_prime(num):
    """Перевірка числа на простоту."""
    if num == 2:
        return True
    if num < 2 or num % 2 == 0:
        return False
    for n in range(3, int(num**0.5) + 2, 2):
        if num % n == 0:
            return False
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

def encrypt_rsa(package, public_key):
    e, n = public_key
    if isinstance(package, list):
        return [pow(m, e, n) for m in package]
    return pow(package, e, n)

def decrypt_rsa(package, private_key):
    """Розшифрування повідомлення."""
    d, n = private_key
    if isinstance(package, list):
        return [pow(c, d, n) for c in package]
    return pow(package, d, n)

def get_char_index(char):
    """Повертає номер букви в алфавіті (спрощено: ASCII код)."""
    return ord(char)

def custom_hash(message, n):
    h = 0
    for char in message:
        m_i = get_char_index(char)
        h = pow(h + m_i, 2, n)
    return h

class Voter:
    def __init__(self, name, p, q):
        self.name = name
        self.public_key, self.private_key = generate_keypair(p, q)
        self.cec_public_key = None
        
    def set_cec_public_key(self, key):
        self.cec_public_key = key

    def prepare_ballot(self, candidate_name):
        print(f"[{self.name}] Готує бюлетень за кандидата: {candidate_name}")

        my_n = self.private_key[1]
        msg_hash = custom_hash(candidate_name, my_n)
        signature = decrypt_rsa(msg_hash, self.private_key)

        payload = {
            "voter_name": [ord(c) for c in self.name],
            "candidate": [ord(c) for c in candidate_name],
            "signature": signature
        }

        encrypted_payload = {
            "voter_name": encrypt_rsa(payload["voter_name"], self.cec_public_key),
            "candidate": encrypt_rsa(payload["candidate"], self.cec_public_key),
            "signature": encrypt_rsa(payload["signature"], self.cec_public_key)
        }
        return encrypted_payload

class CEC:
    def __init__(self, p, q):
        self.public_key, self.private_key = generate_keypair(p, q)
        self.voters_registry = {}
        self.voted_voters = set()
        self.votes = {}
        print(f"[ЦВК] Ініціалізовано. Публічний ключ: {self.public_key}")

    def register_voter(self, voter):
        """Реєстрація виборця (збереження його публічного ключа)."""
        self.voters_registry[voter.name] = voter.public_key
        print(f"[ЦВК] Зареєстровано виборця: {voter.name}")

    def receive_ballot(self, encrypted_ballot):
        try:
            voter_name_ords = decrypt_rsa(encrypted_ballot["voter_name"], self.private_key)
            candidate_ords = decrypt_rsa(encrypted_ballot["candidate"], self.private_key)
            signature = decrypt_rsa(encrypted_ballot["signature"], self.private_key)
            voter_name = "".join([chr(i) for i in voter_name_ords])
            candidate = "".join([chr(i) for i in candidate_ords])
            print(f"\n[ЦВК] Отримано бюлетень від: {voter_name}")

            if voter_name not in self.voters_registry:
                print(f"[ЦВК] ПОМИЛКА: Виборець '{voter_name}' не зареєстрований! Бюлетень відхилено.")
                return

            if voter_name in self.voted_voters:
                print(f"[ЦВК] ПОМИЛКА: Виборець '{voter_name}' вже голосував! Бюлетень відхилено.")
                return

            voter_pub_key = self.voters_registry[voter_name]
            voter_n = voter_pub_key[1]
            calculated_hash = custom_hash(candidate, voter_n)
            decrypted_hash = encrypt_rsa(signature, voter_pub_key)
            if calculated_hash != decrypted_hash:
                print(f"[ЦВК] ПОМИЛКА: Невірний цифровий підпис! (Очікувалось: {calculated_hash}, Отримано: {decrypted_hash}). Бюлетень відхилено (можливо пошкоджено).")
                return
            # 5. Зарахування голосу
            self.voted_voters.add(voter_name)
            if candidate not in self.votes:
                self.votes[candidate] = 0
            self.votes[candidate] += 1
            print(f"[ЦВК] Голос від '{voter_name}' за '{candidate}' успішно зараховано.")

        except Exception as e:
            print(f"[ЦВК] КРИТИЧНА ПОМИЛКА при обробці: {e}")

    def show_results(self):
        """Виведення результатів голосування."""
        print("\n--- Результати голосування ---")
        if not self.votes:
            print("Голосів не отримано.")
            return

        sorted_votes = sorted(self.votes.items(), key=lambda item: item[1], reverse=True)
        
        for candidate, count in sorted_votes:
            print(f"{candidate}: {count}")

        if len(sorted_votes) >= 2 and sorted_votes[0][1] == sorted_votes[1][1]:
            print("УВАГА: Кандидати набрали однакову кількість голосів! Потрібне повторне голосування.")
        else:
            print(f"Переможець: {sorted_votes[0][0]}")

def main():
    print("=== Лабораторна робота №1: Протокол Е-голосування ===\n")
    cec = CEC(p=61, q=53)

    voters = [
        Voter("Voter1", 17, 19),
        Voter("Voter2", 23, 29),
        Voter("Voter3", 13, 31),
        Voter("Voter4", 41, 43),
        Voter("Voter5", 47, 59)
    ]
    
    candidates = ["Candidate A", "Candidate B"]

    for v in voters:
        cec.register_voter(v)
        v.set_cec_public_key(cec.public_key)
        
    print("\n--- Початок голосування ---\n")

    ballot1 = voters[0].prepare_ballot(candidates[0])
    cec.receive_ballot(ballot1)

    ballot2 = voters[1].prepare_ballot(candidates[1])
    cec.receive_ballot(ballot2)

    ballot3 = voters[2].prepare_ballot(candidates[0])
    cec.receive_ballot(ballot3)
    
    print("\n--- Тестування позаштатних ситуацій ---\n")

    print(">>> Тест: Спроба повторного голосування (Voter1)")
    ballot1_retry = voters[0].prepare_ballot(candidates[1]) # Навіть якщо змінив думку
    cec.receive_ballot(ballot1_retry)

    print(">>> Тест: Незареєстрований виборець")
    fake_voter = Voter("Hacker", 67, 71)
    fake_voter.set_cec_public_key(cec.public_key)
    fake_ballot = fake_voter.prepare_ballot(candidates[1])
    cec.receive_ballot(fake_ballot)

    print(">>> Тест: Пошкоджений бюлетень (Voter4)")
    # Voter4 формує правильний бюлетень
    ballot4 = voters[3].prepare_ballot(candidates[0])
    ballot4["signature"] = 123456789 
    
    cec.receive_ballot(ballot4)

    print(">>> (Voter4 намагається проголосувати чесно після невдачі)")
    ballot4_real = voters[3].prepare_ballot(candidates[0])
    cec.receive_ballot(ballot4_real)
    ballot5 = voters[4].prepare_ballot(candidates[1])
    cec.receive_ballot(ballot5)
    
    cec.show_results()
    
    print("\n>>> Демонстрація сценарію нічиєї (штучно)")
    cec.votes = {candidates[0]: 1, candidates[1]: 1}
    cec.show_results()

if __name__ == "__main__":
    main()