import random
import hashlib
import json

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

def encrypt_rsa(message, key):
    """Шифрування: m^e mod n"""
    exp, n = key
    if isinstance(message, int):
        return pow(message, exp, n)
    raise ValueError("Повідомлення має бути числом")

def decrypt_rsa(ciphertext, key):
    """Розшифрування: c^d mod n"""
    exp, n = key
    if isinstance(ciphertext, int):
        return pow(ciphertext, exp, n)
    raise ValueError("Шифротекст має бути числом")

def sign_message(message_int, private_key):

    d, n = private_key
    return pow(message_int, d, n)

def verify_signature(message_int, signature, public_key):

    e, n = public_key
    return pow(signature, e, n) == message_int

def string_to_int(s):

    return int(hashlib.sha256(s.encode()).hexdigest(), 16) % 2000

class RegistrationBureau:
    def __init__(self):
        self.registered_voters = {} # Name -> RN
        self.valid_rns = set()

    def register_voter(self, name):
        if name in self.registered_voters:
            print(f"[БР] ВІДМОВА: Виборець {name} вже зареєстрований.")
            return None

        rn = random.randint(1000000, 9999999)
        while rn in self.valid_rns:
             rn = random.randint(1000000, 9999999)
             
        self.registered_voters[name] = rn
        self.valid_rns.add(rn)
        print(f"[БР] Видано RN для {name}.")
        return rn

    def get_rn_list(self):

        return list(self.valid_rns)
    
    def get_voter_list(self):

        return list(self.registered_voters.keys())

class ElectionCommission:
    def __init__(self, p, q):
        self.public_key, self.private_key = generate_keypair(p, q)
        self.valid_rns = set()
        self.used_rns = set()
        self.votes = {} # Candidate -> Count
        self.audit_log = {} # ID -> {Vote, Signature}
        print(f"[ВК] Ініціалізовано. Публічний ключ: {self.public_key}")
    
    def set_rn_list(self, rn_list):
        self.valid_rns = set(rn_list)
        print(f"[ВК] Отримано список валідних RN ({len(rn_list)} штук).")

    def receive_vote(self, encrypted_package):
        print("\n[ВК] Отримано зашифрований пакет...")
        try:
            decrypted_chars = [chr(decrypt_rsa(c, self.private_key)) for c in encrypted_package]
            decrypted_json = "".join(decrypted_chars)
            data = json.loads(decrypted_json)
            voter_id = data["ID"]
            rn = data["RN"]
            vote = data["Vote"]
            signature = data["Signature"]
            voter_pub_key = tuple(data["PublicKey"])
            print(f"[ВК] Розшифровано: ID={voter_id}, RN={rn}, Vote={vote}")

            if rn not in self.valid_rns:
                print(f"[ВК] ВІДМОВА: Невалідний RN ({rn}).")
                return
            if rn in self.used_rns:
                print(f"[ВК] ВІДМОВА: RN ({rn}) вже був використаний!")
                return

            content_str = f"{voter_id}:{rn}:{vote}"
            content_int = string_to_int(content_str)
            
            if not verify_signature(content_int, signature, voter_pub_key):
                print(f"[ВК] ВІДМОВА: Невірний цифровий підпис!")
                return

            if voter_id in self.audit_log:
                print(f"[ВК] ВІДМОВА: ID {voter_id} вже існує в базі!")
                return

            self.used_rns.add(rn)
            self.audit_log[voter_id] = {"Vote": vote, "Signature": signature}
            
            if vote not in self.votes:
                self.votes[vote] = 0
            self.votes[vote] += 1
            
            print(f"[ВК] Голос успішно зараховано за {vote}.")

        except Exception as e:
            print(f"[ВК] Помилка обробки: {e}")

    def show_results(self):
        print("\n=== Результати голосування (ВК) ===")
        for cand, count in self.votes.items():
            print(f"{cand}: {count}")
        print("\n--- Опублікований список бюлетенів (ID -> Голос) ---")
        for vid, info in self.audit_log.items():
            print(f"ID: {vid} | Vote: {info['Vote']} | Sig: {info['Signature']}")


class Voter:
    def __init__(self, name, p, q):
        self.name = name
        self.public_key, self.private_key = generate_keypair(p, q)
        self.rn = None
        self.id = random.randint(10000, 99999)
        print(f"[{self.name}] Створено. ID: {self.id}")

    def get_rn(self, bureau):
        response = bureau.register_voter(self.name)
        if response is not None:
            self.rn = response

    def vote(self, commission, candidate, fake_rn=None, fake_id=None):
        rn_to_use = fake_rn if fake_rn else self.rn
        id_to_use = fake_id if fake_id else self.id
        
        if not rn_to_use:
            print(f"[{self.name}] Немає RN для голосування!")
            return

        print(f"[{self.name}] Голосує за {candidate}...")
        content_str = f"{id_to_use}:{rn_to_use}:{candidate}"
        content_int = string_to_int(content_str)
        signature = sign_message(content_int, self.private_key)
        package = {
            "ID": id_to_use,
            "RN": rn_to_use,
            "Vote": candidate,
            "Signature": signature,
            "PublicKey": self.public_key
        }
        
        package_json = json.dumps(package)
        encrypted_package = [encrypt_rsa(ord(c), commission.public_key) for c in package_json]
        commission.receive_vote(encrypted_package)

    def verify_my_vote(self, commission_audit_log):
        if self.id in commission_audit_log:
            recorded_vote = commission_audit_log[self.id]["Vote"]
            print(f"[{self.name}] Перевірка: Мій голос (ID {self.id}) враховано за {recorded_vote}.")
        else:
            print(f"[{self.name}] УВАГА: Мій голос (ID {self.id}) НЕ знайдено в списках!")


# --- Main Execution ---

def main():
    print("=== Лабораторна робота №3: Розподіл повноважень ===\n")
    
    # Ініціалізація
    # Використовуємо достатньо великі прості числа для RSA
    # p*q має бути більше за код символу (255), тут n ~ 11000
    bureau = RegistrationBureau()
    commission = ElectionCommission(p=103, q=107) 
    
    candidates = ["FirstCandidate", "SecondCandidate"]
    voters = [Voter(f"Voter{i+1}", 61, 53) for i in range(5)] # p,q для виборців
    
    print("\n--- Реєстрація (БР) ---")
    for v in voters:
        v.get_rn(bureau)
        
    # Тест: Повторна реєстрація
    print("\n>>> Тест: Voter1 намагається отримати RN вдруге")
    voters[0].get_rn(bureau)
    
    # Передача списків
    print("\n--- Передача списків RN до ВК ---")
    rn_list = bureau.get_rn_list()
    commission.set_rn_list(rn_list)
    
    print("\n--- Голосування ---")
    
    # Нормальне голосування
    voters[0].vote(commission, "FirstCandidate")
    voters[1].vote(commission, "SecondCandidate")
    voters[2].vote(commission, "FirstCandidate")
    
    # Тест: Повторне голосування (той самий RN)
    print("\n>>> Тест: Voter1 голосує вдруге (той самий RN, той самий ID)")
    voters[0].vote(commission, "SecondCandidate")
    
    # Тест: Повторне голосування з новим ID (але старим RN)
    print("\n>>> Тест: Voter1 голосує вдруге з новим ID (але старим RN)")
    voters[0].vote(commission, "SecondCandidate", fake_id=99999)
    
    # Тест: Голосування з невалідним RN
    print("\n>>> Тест: Атакуючий голосує з вигаданим RN")
    voters[3].vote(commission, "SecondCandidate", fake_rn=123456789) # Voter 4 ще не голосував, але використовує фейк RN
    
    # До-голосування решти чесних
    voters[3].vote(commission, "SecondCandidate") # Тепер чесно
    voters[4].vote(commission, "FirstCandidate")
    
    print("\n--- Кінцеві результати ---")
    commission.show_results()
    
    print("\n--- Перевірка виборцями ---")
    for v in voters:
        v.verify_my_vote(commission.audit_log)

if __name__ == "__main__":
    main()
