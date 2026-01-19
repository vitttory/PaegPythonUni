import random
import hashlib

# --- RSA & Math Helpers ---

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
    exp, n = key
    if isinstance(message, int):
        return pow(message, exp, n)
    raise ValueError("Повідомлення має бути числом")

def decrypt_rsa(ciphertext, key):
    exp, n = key
    if isinstance(ciphertext, int):
        return pow(ciphertext, exp, n)
    raise ValueError("Шифротекст має бути числом")

def blind_message(message, pub_key):
    e, n = pub_key
    while True:
        r = random.randrange(2, n)
        if gcd(r, n) == 1:
            break
    
    # r^e mod n
    factor = pow(r, e, n)
    # m * r^e mod n
    blinded_msg = (message * factor) % n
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

    return int(hashlib.sha256(s.encode()).hexdigest(), 16) % 1000 # Обрізаємо для демо


class Voter:
    def __init__(self, name, p, q):
        self.name = name
        self.public_key, self.private_key = generate_keypair(p, q)
        self.cec_public_key = None
        self.voter_id = random.randint(10000, 99999)
        self.ballot_sets = []
        self.masking_factors = []
        self.signed_ballots = None
        self.final_choice = None

    def set_cec_public_key(self, key):
        self.cec_public_key = key

    def generate_ballots(self, candidates, cheat_mode=False):
        self.ballot_sets = []
        self.masking_factors = []
        print(f"[{self.name}] Генерує 10 наборів бюлетенів (ID: {self.voter_id})...")
        for i in range(10):
            current_set = []
            current_factors = []
            current_id = self.voter_id
            if cheat_mode and i == 9: 
                current_id = 99999 # Fake ID
                print(f"[{self.name}] (ШАХРАЙСТВО) Підміна ID у наборі #{i+1}")
            for candidate in candidates:
                ballot_content = f"{current_id}:{candidate}"
                ballot_int = string_to_int(ballot_content)
                blinded_msg, r = blind_message(ballot_int, self.cec_public_key)
                current_set.append({
                    "content_str": ballot_content, # Зберігаємо для себе
                    "content_int": ballot_int,
                    "blinded": blinded_msg,
                    "candidate": candidate
                })
                current_factors.append(r)
            
            self.ballot_sets.append(current_set)
            self.masking_factors.append(current_factors)

    def get_blinded_packages(self):
        """Повертає лише замасковані значення для відправки в ЦВК"""
        packages = []
        for b_set in self.ballot_sets:
            pkg_set = [b["blinded"] for b in b_set]
            packages.append(pkg_set)
        return packages

    def reveal_factors(self, indices):
        """Розкриває множники та вміст для перевірки ЦВК"""
        revealed_data = []
        for idx in indices:
            # Повертаємо r та оригінальний вміст (або int) для перевірки
            set_data = []
            for i, ballot in enumerate(self.ballot_sets[idx]):
                set_data.append({
                    "r": self.masking_factors[idx][i],
                    "content_int": ballot["content_int"],
                    "content_str": ballot["content_str"]
                })
            revealed_data.append(set_data)
        return revealed_data

    def receive_blind_signature(self, signed_blinded_set, set_index):
        print(f"[{self.name}] Отримано підпис для набору #{set_index + 1}. Знімаємо маску...")
        self.signed_ballots = []
        original_set = self.ballot_sets[set_index]
        factors = self.masking_factors[set_index]
        for i, signed_blinded in enumerate(signed_blinded_set):
            r = factors[i]
            signature = unblind_signature(signed_blinded, r, self.cec_public_key)
            if verify_signature(original_set[i]["content_int"], signature, self.cec_public_key):
                self.signed_ballots.append({
                    "candidate": original_set[i]["candidate"],
                    "content_str": original_set[i]["content_str"],
                    "signature": signature
                })
            else:
                print(f"[{self.name}] ПОМИЛКА: Підпис ЦВК невалідний після зняття маски!")

    def vote(self, candidate_name):
        """Обирає бюлетень і відправляє його (зашифрованим)"""
        if not self.signed_ballots:
            print(f"[{self.name}] Немає підписаних бюлетенів!")
            return None

        # Знаходимо бюлетень за кандидата
        chosen_ballot = next((b for b in self.signed_ballots if b["candidate"] == candidate_name), None)
        if not chosen_ballot:
            print(f"[{self.name}] Не знайдено бюлетень за {candidate_name}")
            return None

        print(f"[{self.name}] Голосує за {candidate_name} (ID: {self.voter_id})...")

        # Формуємо пакет голосу
        vote_payload = {
            "content": chosen_ballot["content_str"], # "ID:Candidate"
            "signature": chosen_ballot["signature"]
        }
        content_int = string_to_int(vote_payload["content"]) # Це хеш, який підписаний.
        encrypted_vote = {
            "content_chars": [encrypt_rsa(ord(c), self.cec_public_key) for c in vote_payload["content"]],
            "signature": encrypt_rsa(vote_payload["signature"], self.cec_public_key)
        }
        
        return encrypted_vote

class CEC:
    def __init__(self, p, q):
        self.public_key, self.private_key = generate_keypair(p, q)
        self.registered_voters = set()
        self.issued_signatures = set()
        self.used_ids = set()
        self.votes = {}
        self.audit_log = []
        print(f"[ЦВК] Ініціалізовано. Публічний ключ: {self.public_key}")

    def register_voter(self, name):
        self.registered_voters.add(name)
        print(f"[ЦВК] Зареєстровано: {name}")

    def process_blind_signature_request(self, voter_name, blinded_sets, voter_obj):
        print(f"\n[ЦВК] Отримано запит на підпис від {voter_name} (10 наборів).")
        
        if voter_name not in self.registered_voters:
            print(f"[ЦВК] ВІДМОВА: {voter_name} не зареєстрований.")
            return None
        
        if voter_name in self.issued_signatures:
            print(f"[ЦВК] ВІДМОВА: {voter_name} вже отримав підпис.")
            return None

        all_indices = list(range(10))
        check_indices = random.sample(all_indices, 9)
        sign_index = [i for i in all_indices if i not in check_indices][0]
        
        print(f"[ЦВК] Вибрано для перевірки набори: {check_indices}")
        print(f"[ЦВК] Буде підписано набір: #{sign_index + 1}")
        revealed_data = voter_obj.reveal_factors(check_indices)

        seen_id = None
        
        for i, set_data in enumerate(revealed_data): # Перебір 9 наборів
            original_blinded_set = blinded_sets[check_indices[i]]
            candidates_in_set = set()
            for j, item in enumerate(set_data): # Перебір бюлетенів в наборі
                r = item["r"]
                content_int = item["content_int"]
                content_str = item["content_str"] # "ID:Candidate"
                calc_blinded, _ = blind_message(content_int, self.public_key)
                e, n = self.public_key
                calc_blinded_verify = (content_int * pow(r, e, n)) % n
                if calc_blinded_verify != original_blinded_set[j]:
                    print(f"[ЦВК] ШАХРАЙСТВО: Математична невідповідність у наборі {check_indices[i]}")
                    return None
                parts = content_str.split(":")
                if len(parts) != 2:
                    print(f"[ЦВК] ШАХРАЙСТВО: Невірний формат бюлетеня")
                    return None
                vid, cand = parts
                if seen_id is None:
                    seen_id = vid
                elif seen_id != vid:
                    print(f"[ЦВК] ШАХРАЙСТВО: Різні ID виборця! ({seen_id} vs {vid})")
                    return None
                
                candidates_in_set.add(cand)
            
            # Перевірка повноти кандидатів (спрощено: чи їх 2)
            if len(candidates_in_set) != 2: # Hardcoded for 2 candidates
                 print(f"[ЦВК] ШАХРАЙСТВО: Невірний набір кандидатів")
                 return None

        print(f"[ЦВК] Перевірка 9 наборів успішна. ID виборця (прихований): {seen_id}")
        

        set_to_sign = blinded_sets[sign_index]
        signed_blinded_set = []
        
        d, n = self.private_key
        for blinded_msg in set_to_sign:
            # s' = (m')^d mod n
            sig = pow(blinded_msg, d, n)
            signed_blinded_set.append(sig)
            
        self.issued_signatures.add(voter_name)
        print(f"[ЦВК] Набір #{sign_index + 1} підписано і відправлено {voter_name}.")
        
        return signed_blinded_set, sign_index

    def receive_vote(self, encrypted_vote):
        try:
            # Розшифрування
            content_chars_enc = encrypted_vote["content_chars"]
            sig_enc = encrypted_vote["signature"]
            content_str = "".join([chr(decrypt_rsa(c, self.private_key)) for c in content_chars_enc])
            signature = decrypt_rsa(sig_enc, self.private_key)
            print(f"\n[ЦВК] Отримано зашифрований голос. Розшифровано: {content_str}")
            content_int = string_to_int(content_str)
            if not verify_signature(content_int, signature, self.public_key):
                print(f"[ЦВК] ПОМИЛКА: Невірний підпис бюлетеня! Голос відхилено.")
                return
            parts = content_str.split(":")
            vid, candidate = parts
            
            if vid in self.used_ids:
                print(f"[ЦВК] ПОМИЛКА: Бюлетень з ID {vid} вже голосував! (Дублікат).")
                return
            self.used_ids.add(vid)
            # Зарахування
            if candidate not in self.votes:
                self.votes[candidate] = 0
            self.votes[candidate] += 1
            
            self.audit_log.append(f"ID:{vid} -> {candidate}")
            print(f"[ЦВК] Голос зараховано: {candidate}")
            
        except Exception as e:
            print(f"[ЦВК] Помилка обробки голосу: {e}")

    def show_results(self):
        print("\n=== Результати голосування ===")
        for cand, count in self.votes.items():
            print(f"{cand}: {count}")
        print("\n--- Аудит (ID -> Голос) ---")
        for entry in self.audit_log:
            print(entry)


# --- Main Simulation ---

def main():
    print("=== Лабораторна робота №2: Сліпі підписи ===\n")
    
    # 1. Ініціалізація
    # Використовуємо прості числа для ключів (достатньо великі для демо)
    cec = CEC(p=103, q=107) # n = 11021
    candidates = ["Alice", "Bob"]
    
    voters = []
    for i in range(5):
        v = Voter(f"Voter{i+1}", 61, 53) # p, q для виборця (не критично)
        v.set_cec_public_key(cec.public_key)
        cec.register_voter(v.name)
        voters.append(v)

    print("\n--- Етап 1: Отримання сліпих підписів ---\n")
    
    # Voter 1 (Normal)
    voters[0].generate_ballots(candidates)
    blinded_pkgs = voters[0].get_blinded_packages()
    resp = cec.process_blind_signature_request(voters[0].name, blinded_pkgs, voters[0])
    if resp:
        signed_set, idx = resp
        voters[0].receive_blind_signature(signed_set, idx)

    # Voter 2 (Normal)
    voters[1].generate_ballots(candidates)
    blinded_pkgs = voters[1].get_blinded_packages()
    resp = cec.process_blind_signature_request(voters[1].name, blinded_pkgs, voters[1])
    if resp:
        signed_set, idx = resp
        voters[1].receive_blind_signature(signed_set, idx)

    # Test Case A: Voter 1 tries to get signature again
    print("\n>>> Тест A: Voter1 намагається отримати підпис вдруге")
    cec.process_blind_signature_request(voters[0].name, blinded_pkgs, voters[0])

    # Test Case C: Cheater tries to slip in bad ID
    print("\n>>> Тест C: Voter3 (Шахрай) намагається підсунути різні ID")
    voters[2].generate_ballots(candidates, cheat_mode=True)
    blinded_pkgs = voters[2].get_blinded_packages()
    # ЦВК має виявити це з ймовірністю 90%. 
    # Оскільки ми рандомимо, може і не виявити (якщо вибере 10-й набір для підпису, а 9 перевірить).
    # Але якщо шахрай змінює ID в одному наборі, шанс викриття 9/10.
    # Якщо шахрай змінює у всіх - то ID буде однаковий, але це просто інший ID.
    # У коді generate_ballots(cheat_mode=True) змінює ID тільки в останньому (9-му індексі) наборі.
    # Якщо ЦВК вибере індекси для перевірки, що включають 9-й, вона побачить Fake ID і порівняє з іншими.
    resp = cec.process_blind_signature_request(voters[2].name, blinded_pkgs, voters[2])
    if resp:
        print("!!! Шахраю пощастило (ЦВК не відкрила підроблений набір) !!!")
        signed_set, idx = resp
        voters[2].receive_blind_signature(signed_set, idx)
    else:
        print("!!! Шахрая спіймано !!!")

    print("\n--- Етап 2: Голосування ---\n")
    
    # Voter 1 votes for Alice
    vote_pkg = voters[0].vote("Alice")
    if vote_pkg:
        cec.receive_vote(vote_pkg)

    # Voter 2 votes for Bob
    vote_pkg = voters[1].vote("Bob")
    if vote_pkg:
        cec.receive_vote(vote_pkg)

    # Test Case B: Voter 1 tries to vote again (same ID)
    print("\n>>> Тест B: Voter1 намагається проголосувати вдруге (тим самим бюлетенем)")
    if vote_pkg:
        cec.receive_vote(vote_pkg)
        
    # Test Case B2: Voter 1 tries to vote with the SECOND ballot from the signed set (for Bob)
    print("\n>>> Тест B2: Voter1 намагається проголосувати іншим бюлетенем з того ж набору")
    vote_pkg_2 = voters[0].vote("Bob") # Це згенерує пакет з тим самим ID
    if vote_pkg_2:
        cec.receive_vote(vote_pkg_2)

    print("\n--- Підсумки ---")
    cec.show_results()

if __name__ == "__main__":
    main()
