from __future__ import annotations

from dataclasses import dataclass

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = 37095705934669439343138083508754565189542113879843219016388785533085940283555
SQRT_M1 = (
    19681161376707505956807079304988542015446066515923890162744021073123829784752
)
SQRT_AD_MINUS_ONE = (
    25063068953384623474111414158702152701244531502492656460079210482610430750235
)
INVSQRT_A_MINUS_D = (
    54469307008909316920995813868745141605393597292927456921205312896311721017578
)
ONE_MINUS_D_SQ = (
    1159843021668779879193775521855586647937357759715417654439879720876111806838
)
D_MINUS_ONE_SQ = (
    40440834346308536858101042469323190826248399146238708352240133220865137265952
)


@dataclass(frozen=True, eq=False)
class Point:
    x: int
    y: int
    z: int
    t: int

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Point):
            return NotImplemented
        return equal(self, other)


IDENTITY = Point(0, 1, 1, 0)


def _field(value: int) -> int:
    return value % P


def _is_negative(value: int) -> bool:
    return _field(value) & 1 == 1


def _abs(value: int) -> int:
    value = _field(value)
    return (-value) % P if _is_negative(value) else value


def sqrt_ratio_m1(u: int, v: int) -> tuple[bool, int]:
    u = _field(u)
    v = _field(v)
    v3 = v * v % P * v % P
    v7 = v3 * v3 % P * v % P
    r = u * v3 % P * pow(u * v7 % P, (P - 5) // 8, P) % P
    check = v * r * r % P

    correct_sign_sqrt = check == u
    flipped_sign_sqrt = check == (-u) % P
    flipped_sign_sqrt_i = check == (-u * SQRT_M1) % P
    if flipped_sign_sqrt or flipped_sign_sqrt_i:
        r = SQRT_M1 * r % P

    r = _abs(r)
    was_square = correct_sign_sqrt or flipped_sign_sqrt
    return was_square, r


def decode(encoded: bytes | bytearray | memoryview) -> Point:
    try:
        encoded = bytes(encoded)
    except (TypeError, ValueError) as exc:
        raise ValueError("Ristretto encoding must be bytes") from exc
    if len(encoded) != 32:
        raise ValueError("Ristretto encoding must be 32 bytes")

    s = int.from_bytes(encoded, "little")
    if s < 0 or s >= P:
        raise ValueError("non-canonical Ristretto field element")
    if _is_negative(s):
        raise ValueError("negative Ristretto field element")

    ss = s * s % P
    u1 = (1 - ss) % P
    u2 = (1 + ss) % P
    u2_sqr = u2 * u2 % P
    v = (-D * u1 * u1 - u2_sqr) % P
    was_square, invsqrt = sqrt_ratio_m1(1, v * u2_sqr)

    den_x = invsqrt * u2 % P
    den_y = invsqrt * den_x % P * v % P
    x = _abs(2 * s * den_x)
    y = u1 * den_y % P
    t = x * y % P

    if not was_square:
        raise ValueError("Ristretto encoding has no square root")
    if _is_negative(t):
        raise ValueError("negative Ristretto x*y")
    if y == 0:
        raise ValueError("Ristretto encoding has y = 0")
    return Point(x, y, 1, t)


def encode(point: Point) -> bytes:
    x0, y0, z0, t0 = point.x, point.y, point.z, point.t
    u1 = (z0 + y0) * (z0 - y0) % P
    u2 = x0 * y0 % P
    _, invsqrt = sqrt_ratio_m1(1, u1 * u2 * u2)

    den1 = invsqrt * u1 % P
    den2 = invsqrt * u2 % P
    z_inv = den1 * den2 % P * t0 % P

    ix0 = x0 * SQRT_M1 % P
    iy0 = y0 * SQRT_M1 % P
    enchanted_denominator = den1 * INVSQRT_A_MINUS_D % P
    rotate = _is_negative(t0 * z_inv)

    x = iy0 if rotate else x0
    y = ix0 if rotate else y0
    den_inv = enchanted_denominator if rotate else den2
    if _is_negative(x * z_inv):
        y = -y % P

    s = _abs(den_inv * (z0 - y))
    return s.to_bytes(32, "little")


def equal(left: Point, right: Point) -> bool:
    return (
        left.x * right.y % P == left.y * right.x % P
        or left.y * right.y % P == left.x * right.x % P
    )


def add(left: Point, right: Point) -> Point:
    a = (left.y - left.x) * (right.y - right.x) % P
    b = (left.y + left.x) * (right.y + right.x) % P
    c = 2 * D * left.t * right.t % P
    d = 2 * left.z * right.z % P
    e = (b - a) % P
    f = (d - c) % P
    g = (d + c) % P
    h = (b + a) % P
    return Point(e * f % P, g * h % P, f * g % P, e * h % P)


def negate(point: Point) -> Point:
    return Point(-point.x % P, point.y % P, point.z % P, -point.t % P)


def subtract(left: Point, right: Point) -> Point:
    return add(left, negate(right))


def scalar_mult(scalar: int, point: Point) -> Point:
    scalar %= L
    result = IDENTITY
    addend = point
    while scalar:
        if scalar & 1:
            result = add(result, addend)
        addend = add(addend, addend)
        scalar >>= 1
    return result


def decode_scalar(encoded: bytes | bytearray | memoryview) -> int:
    try:
        encoded = bytes(encoded)
    except (TypeError, ValueError) as exc:
        raise ValueError("scalar encoding must be bytes") from exc
    if len(encoded) != 32:
        raise ValueError("scalar encoding must be 32 bytes")
    scalar = int.from_bytes(encoded, "little")
    if scalar >= L:
        raise ValueError("non-canonical Ristretto scalar")
    return scalar


def encode_scalar(scalar: int) -> bytes:
    return (scalar % L).to_bytes(32, "little")


def reduce_wide(encoded: bytes | bytearray | memoryview) -> int:
    try:
        encoded = bytes(encoded)
    except (TypeError, ValueError) as exc:
        raise ValueError("wide scalar input must be bytes") from exc
    if len(encoded) != 64:
        raise ValueError("wide scalar input must be 64 bytes")
    return int.from_bytes(encoded, "little") % L


_BASE_ENCODING = bytes.fromhex(
    "e2f2ae0a6abc4e71a884a961c500515f"
    "58e30b6aa582dd8db6a65945e08d2d76"
)
BASE_POINT = decode(_BASE_ENCODING)
BASE_TABLE = [IDENTITY]
for _index in range(1, 16):
    BASE_TABLE.append(add(BASE_TABLE[-1], BASE_POINT))
BASE_TABLE = tuple(BASE_TABLE)


def scalar_mult_base(scalar: int) -> Point:
    scalar %= L
    result = IDENTITY
    for shift in range(252 - 4, -1, -4):
        for _ in range(4):
            result = add(result, result)
        digit = (scalar >> shift) & 0xF
        if digit:
            result = add(result, BASE_TABLE[digit])
    return result


def decode_nonidentity(encoded: bytes | bytearray | memoryview) -> Point:
    point = decode(encoded)
    if equal(point, IDENTITY):
        raise ValueError("Ristretto identity is not allowed")
    return point
