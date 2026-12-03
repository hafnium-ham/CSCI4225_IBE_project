"""Scalar multiplication on y^2 = x^3 + x over F_q (the Type A curve) in plain Python.
Two versions: affine (one modular inverse per step) and Jacobian (no inverses).
Used by profile_charm.py to see how far a simple implementation is from PBC."""


def affine_mul(k, P, q):
    def add(A, B):
        if A is None:
            return B
        if B is None:
            return A
        (x1, y1), (x2, y2) = A, B
        if x1 == x2:
            if (y1 + y2) % q == 0:
                return None
            lam = (3 * x1 * x1 + 1) * pow(2 * y1, -1, q) % q
        else:
            lam = (y2 - y1) * pow(x2 - x1, -1, q) % q
        x3 = (lam * lam - x1 - x2) % q
        return x3, (lam * (x1 - x3) - y1) % q

    R = None
    for bit in bin(k)[2:]:
        R = add(R, R)
        if bit == "1":
            R = add(R, P)
    return R


def jacobian_mul(k, P, q):
    """Point (X, Y, Z) means x = X/Z^2, y = Y/Z^3. Doubling and mixed addition
    (second point has Z = 1) use only multiplications; one inverse at the end."""

    def double(X, Y, Z):
        S = 4 * X * Y * Y % q
        M = (3 * X * X + Z ** 4) % q
        X3 = (M * M - 2 * S) % q
        return X3, (M * (S - X3) - 8 * Y ** 4) % q, 2 * Y * Z % q

    def add_affine(X1, Y1, Z1, x2, y2):
        Z1Z1 = Z1 * Z1 % q
        H = (x2 * Z1Z1 - X1) % q
        r = (y2 * Z1 * Z1Z1 - Y1) % q
        if H == 0:
            return double(X1, Y1, Z1) if r == 0 else (1, 1, 0)
        H2 = H * H % q
        H3 = H * H2 % q
        X3 = (r * r - H3 - 2 * X1 * H2) % q
        return X3, (r * (X1 * H2 - X3) - Y1 * H3) % q, Z1 * H % q

    x, y = P
    X, Y, Z = x, y, 1
    for bit in bin(k)[3:]:  # the leading 1 bit is the starting point
        X, Y, Z = double(X, Y, Z)
        if bit == "1":
            X, Y, Z = add_affine(X, Y, Z, x, y)
    zi = pow(Z, -1, q)
    return X * zi * zi % q, Y * zi ** 3 % q
