import cv2
import numpy as np
from random import randrange, getrandbits

# ----------------------------------------------------
# RSA UTILITIES
# ----------------------------------------------------
def power(a, d, n):
    result = 1
    a = a % n
    while d > 0:
        if d & 1:
            result = (result * a) % n
        a = (a * a) % n
        d >>= 1
    return result

def miller_rabin_test(n, d):
    a = randrange(2, n - 2)
    x = power(a, d, n)
    if x == 1 or x == n - 1:
        return True
    while d != n - 1:
        x = (x * x) % n
        d <<= 1
        if x == 1:
            return False
        if x == n - 1:
            return True
    return False

def is_prime(n, k=16):
    if n <= 1 or n % 2 == 0:
        return False
    if n == 2 or n == 3:
        return True

    d = n - 1
    while d % 2 == 0:
        d //= 2

    for _ in range(k):
        if not miller_rabin_test(n, d):
            return False
    return True

def generate_prime(bits):
    while True:
        p = getrandbits(bits)
        p |= (1 << bits - 1) | 1
        if is_prime(p):
            return p

def mod_inverse(e, phi):
    original = phi
    x0, x1 = 0, 1
    while e > 1:
        q = e // phi
        e, phi = phi, e % phi
        x0, x1 = x1 - q * x0, x0
    if x1 < 0:
        x1 += original
    return x1

# ----------------------------------------------------
# RSA-1024 KEY GENERATION
# ----------------------------------------------------
bits = 512   # 512 + 512 = 1024-bit RSA
print("Generating 1024-bit RSA keys...")

P = generate_prime(bits)
Q = generate_prime(bits)
N = P * Q
phi = (P - 1) * (Q - 1)
E = 65537
D = mod_inverse(E, phi)

print("RSA-1024 Ready")
print("N bits =", N.bit_length())
print("Press 'q' to quit.")

# ----------------------------------------------------
# RSA ENCRYPT A DOWNSCALED FRAME
# ----------------------------------------------------
def rsa_encrypt_frame(frame, E, N):
    # Downscale to small size (fast for RSA)
    small = cv2.resize(frame, (160, 120), interpolation=cv2.INTER_AREA)
    gray = cv2.cvtColor(small, cv2.COLOR_BGR2GRAY)

    flat = gray.flatten()

    # RSA encrypt each pixel as Python int
    encrypted_flat = np.array(
        [pow(int(v), E, N) for v in flat], 
        dtype=object
    )

    # for display → mod 256
    display_flat = np.array(
        [int(c % 256) for c in encrypted_flat],
        dtype=np.uint8
    )

    encrypted_img = encrypted_flat.reshape(gray.shape)
    display_img = display_flat.reshape(gray.shape)

    return encrypted_img, display_img

# ----------------------------------------------------
# MAIN LOOP: REAL WEBCAM + RSA DISPLAY
# ----------------------------------------------------
def main():
    cap = cv2.VideoCapture(0, cv2.CAP_DSHOW)  # windows
    if not cap.isOpened():
        print("Camera not accessible")
        return

    print("Encrypting webcam frames using RSA...")

    while True:
        ret, frame = cap.read()
        if not ret:
            break

        encrypted_raw, encrypted_display = rsa_encrypt_frame(frame, E, N)

        # upscale display back to original size
        shown = cv2.resize(encrypted_display, (frame.shape[1], frame.shape[0]),
                           interpolation=cv2.INTER_NEAREST)

        cv2.imshow("RSA Encrypted Webcam", shown)

        if cv2.waitKey(1) & 0xFF == ord('q'):
            break

    cap.release()
    cv2.destroyAllWindows()


main()
