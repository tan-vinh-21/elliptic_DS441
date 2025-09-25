import secrets
import hashlib

# =========================
# Câu 1: Định nghĩa Elliptic Curve và phép cộng điểm
# =========================
class EllipticCurve:
    def __init__(self, a, b, p):
        self.a = a
        self.b = b
        self.p = p

    def point_add(self, P, Q):
        if P is None:
            return Q
        if Q is None:
            return P

        x1, y1 = P
        x2, y2 = Q

        if x1 == x2 and (y1 + y2) % self.p == 0:
            return None

        if P != Q:
            lam = ((y2 - y1) * pow(x2 - x1, -1, self.p)) % self.p
        else:
            lam = ((3 * x1 * x1 + self.a) * pow(2 * y1, -1, self.p)) % self.p

        x3 = (lam * lam - x1 - x2) % self.p
        y3 = (lam * (x1 - x3) - y1) % self.p
        return (x3, y3)


# =========================
# Câu 2: Nhân vô hướng
# =========================
def scalar_multiply(k, P, curve):
    result = None
    addend = P
    while k > 0:
        if k & 1:
            result = curve.point_add(result, addend)
        addend = curve.point_add(addend, addend)
        k >>= 1
    return result


# =========================
# Câu 3: Sinh keypair ECDSA
# =========================
def generate_keypair(curve_params):
    n = curve_params["n"]
    G = curve_params["G"]
    curve = EllipticCurve(curve_params["a"], curve_params["b"], curve_params["p"])
    private_key = secrets.randbelow(n - 1) + 1
    public_key = scalar_multiply(private_key, G, curve)
    return private_key, public_key


# =========================
# Câu 4: Ký ECDSA
# =========================
def ecdsa_sign(message, private_key, curve_params):
    n = curve_params["n"]
    G = curve_params["G"]
    curve = EllipticCurve(curve_params["a"], curve_params["b"], curve_params["p"])
    e = int.from_bytes(hashlib.sha256(message).digest(), "big") % n

    while True:
        k = secrets.randbelow(n - 1) + 1
        R = scalar_multiply(k, G, curve)
        r = R[0] % n
        if r == 0:
            continue
        k_inv = pow(k, -1, n)
        s = (k_inv * (e + r * private_key)) % n
        if s == 0:
            continue
        return (r, s)


# =========================
# Câu 5: Verify ECDSA
# =========================
def ecdsa_verify(message, signature, public_key, curve_params):
    n = curve_params["n"]
    G = curve_params["G"]
    curve = EllipticCurve(curve_params["a"], curve_params["b"], curve_params["p"])

    r, s = signature
    if not (1 <= r < n and 1 <= s < n):
        return False

    e = int.from_bytes(hashlib.sha256(message).digest(), "big") % n
    w = pow(s, -1, n)
    u1 = (e * w) % n
    u2 = (r * w) % n
    X = curve.point_add(scalar_multiply(u1, G, curve),
                        scalar_multiply(u2, public_key, curve))
    if X is None:
        return False
    return (X[0] % n) == r


# =========================
# Câu 6: Kiểm tra tham số
# =========================
def is_valid_curve(a, b, p):
    return (4 * a**3 + 27 * b**2) % p != 0

def is_point_on_curve(point, curve):
    if point is None:
        return True
    x, y = point
    return (y * y - (x**3 + curve.a * x + curve.b)) % curve.p == 0

def point_order(P, curve_params):
    curve = EllipticCurve(curve_params["a"], curve_params["b"], curve_params["p"])
    Q = P
    for k in range(1, curve_params["n"] + 1):
        if Q is None:
            return k
        Q = curve.point_add(Q, P)
    return None


# =========================
# Câu 7: Montgomery ladder
# =========================
def secure_scalar_multiply(k, P, curve):
    R0 = None
    R1 = P
    for bit in bin(k)[2:]:
        if bit == "0":
            R1 = curve.point_add(R0, R1)
            R0 = curve.point_add(R0, R0)
        else:
            R0 = curve.point_add(R0, R1)
            R1 = curve.point_add(R1, R1)
    return R0


# =========================
# Câu 8: ECDSA với nhiều hash
# =========================
def get_hash_func(name):
    if name == "sha1": return hashlib.sha1
    if name == "sha256": return hashlib.sha256
    if name == "sha384": return hashlib.sha384
    if name == "sha512": return hashlib.sha512
    raise ValueError("Hash function không hợp lệ!")

def ecdsa_sign_hash(message, private_key, curve_params, hash_func="sha256"):
    n = curve_params["n"]
    G = curve_params["G"]
    curve = EllipticCurve(curve_params["a"], curve_params["b"], curve_params["p"])
    h = get_hash_func(hash_func)
    e = int.from_bytes(h(message).digest(), "big") % n

    while True:
        k = secrets.randbelow(n - 1) + 1
        R = scalar_multiply(k, G, curve)
        r = R[0] % n
        if r == 0:
            continue
        k_inv = pow(k, -1, n)
        s = (k_inv * (e + r * private_key)) % n
        if s == 0:
            continue
        return (r, s)

def ecdsa_verify_hash(message, signature, public_key, curve_params, hash_func="sha256"):
    n = curve_params["n"]
    G = curve_params["G"]
    curve = EllipticCurve(curve_params["a"], curve_params["b"], curve_params["p"])
    r, s = signature
    if not (1 <= r < n and 1 <= s < n):
        return False

    h = get_hash_func(hash_func)
    e = int.from_bytes(h(message).digest(), "big") % n
    w = pow(s, -1, n)
    u1 = (e * w) % n
    u2 = (r * w) % n
    X = curve.point_add(scalar_multiply(u1, G, curve),
                        scalar_multiply(u2, public_key, curve))
    if X is None:
        return False
    return (X[0] % n) == r


# =========================
# Câu 9: Batch Verify
# =========================
def batch_verify(messages_signatures_keys, curve_params):
    n = curve_params["n"]
    G = curve_params["G"]
    curve = EllipticCurve(curve_params["a"], curve_params["b"], curve_params["p"])
    acc = None
    for (message, sig, pub) in messages_signatures_keys:
        r, s = sig
        if not (1 <= r < n and 1 <= s < n):
            return False
        e = int.from_bytes(hashlib.sha256(message).digest(), "big") % n
        w = pow(s, -1, n)
        u1 = (e * w) % n
        u2 = (r * w) % n
        coeff = secrets.randbelow(n - 1) + 1
        term = curve.point_add(scalar_multiply(coeff * u1, G, curve),
                               scalar_multiply(coeff * u2, pub, curve))
        acc = curve.point_add(acc, term)
    return acc is not None


# =========================
# Câu 10: Demo ECDSA
# =========================
class ECDSADemo:
    def __init__(self):
        self.curve_params = {
            "a": 0, "b": 7,
            "p": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
            "G": (55066263022277343669578718895168534326250603453777594175500187360389116729240,
                  32670510020758816978083085130507043184471273380659243275938904335757337482424),
            "n": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        }

    def generate_keys(self):
        priv, pub = generate_keypair(self.curve_params)
        print("Private Key:", hex(priv))
        print("Public Key:", pub)
        return priv, pub

    def sign_message(self, message, private_key_hex):
        private_key = int(private_key_hex, 16)
        sig = ecdsa_sign(message.encode(), private_key, self.curve_params)
        print("Signature:", sig)
        return sig

    def verify_signature(self, message, signature, public_key):
        valid = ecdsa_verify(message.encode(), signature, public_key, self.curve_params)
        print("Verify result:", valid)
        return valid

    def demo_workflow(self):
        priv, pub = self.generate_keys()
        msg = "Hello Blockchain!"
        sig = self.sign_message(msg, hex(priv))
        self.verify_signature(msg, sig, pub)


# =========================
# Menu chính
# =========================
def main_menu():
    demo = ECDSADemo()
    while True:
        print("\n=== MENU ECDSA DEMO ===")
        print("0. Thoát")
        print("1. Câu 1: Point Addition")
        print("2. Câu 2: Scalar Multiplication")
        print("3. Câu 3: Sinh khóa ECDSA")
        print("4. Câu 4: Ký ECDSA")
        print("5. Câu 5: Verify ECDSA")
        print("6. Câu 6: Kiểm tra tham số và điểm")
        print("7. Câu 7: Secure Scalar Multiplication")
        print("8. Câu 8: ECDSA với nhiều hàm hash")
        print("9. Câu 9: Batch Verify")
        print("10. Câu 10: Demo Workflow")
        choice = input("Nhập lựa chọn (0-10): ")

        if choice == "0":
            print("Thoát chương trình.")
            break

        elif choice == "1":
            curve = EllipticCurve(0, 7, 17)
            x1, y1 = map(int, input("Nhập điểm P (x y): ").split())
            x2, y2 = map(int, input("Nhập điểm Q (x y): ").split())
            P, Q = (x1, y1), (x2, y2)
            print("P+Q =", curve.point_add(P, Q))

        elif choice == "2":
            curve = EllipticCurve(0, 7, 17)
            x, y = map(int, input("Nhập điểm P (x y): ").split())
            k = int(input("Nhập số nhân k: "))
            P = (x, y)
            print(f"{k}*P =", scalar_multiply(k, P, curve))

        elif choice == "3":
            priv, pub = demo.generate_keys()
            print("Private key (hex):", hex(priv))
            print("Public key:", pub)

        elif choice == "4":
            priv, pub = demo.generate_keys()
            msg = input("Nhập message để ký: ").encode()
            sig = ecdsa_sign(msg, priv, demo.curve_params)
            print("Chữ ký:", sig)

        elif choice == "5":
            priv, pub = demo.generate_keys()
            msg = input("Nhập message để verify: ").encode()
            sig = ecdsa_sign(msg, priv, demo.curve_params)
            print("Chữ ký tạo:", sig)
            print("Verify:", ecdsa_verify(msg, sig, pub, demo.curve_params))

        elif choice == "6":
            print("Curve hợp lệ:", is_valid_curve(0, 7, 17))
            curve = EllipticCurve(0, 7, 17)
            x, y = map(int, input("Nhập điểm P (x y): ").split())
            P = (x, y)
            print("P có nằm trên curve?", is_point_on_curve(P, curve))

        elif choice == "7":
            curve = EllipticCurve(0, 7, 17)
            x, y = map(int, input("Nhập điểm P (x y): ").split())
            k = int(input("Nhập số nhân k: "))
            P = (x, y)
            print(f"Secure {k}*P =", secure_scalar_multiply(k, P, curve))

        elif choice == "8":
            priv, pub = demo.generate_keys()
            msg = input("Nhập message để ký: ").encode()
            hash_name = input("Chọn hash (sha1, sha256, sha384, sha512): ")
            sig = ecdsa_sign_hash(msg, priv, demo.curve_params, hash_name)
            print("Chữ ký:", sig)
            print("Verify:", ecdsa_verify_hash(msg, sig, pub, demo.curve_params, hash_name))

        elif choice == "9":
            priv, pub = demo.generate_keys()
            msg = input("Nhập message để ký batch: ").encode()
            sig = ecdsa_sign(msg, priv, demo.curve_params)
            ok = batch_verify([(msg, sig, pub)], demo.curve_params)
            print("Batch verify:", ok)

        elif choice == "10":
            demo.demo_workflow()

        else:
            print("Lựa chọn không hợp lệ!")



if __name__ == "__main__":
    main_menu()
