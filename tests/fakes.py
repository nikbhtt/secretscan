"""Fake credentials for tests. Built by concatenation so this file itself never matches a
real token pattern (and doesn't trip GitHub push protection). None of these are valid keys."""
import random
import string

_rnd = random.Random(1234)


def _rand(n, alphabet=string.ascii_letters + string.digits):
    return "".join(_rnd.choice(alphabet) for _ in range(n))


AWS_ID = "AK" + "IA" + _rand(16, string.ascii_uppercase + string.digits)
AWS_SECRET = _rand(40, string.ascii_letters + string.digits + "/+")
GITHUB = "gh" + "p_" + _rand(36)
SLACK = "xo" + "xb-" + _rand(12, string.digits) + "-" + _rand(24)
STRIPE = "sk" + "_live_" + _rand(24)
GOOGLE = "AI" + "za" + _rand(35)
PRIVATE_KEY_HEADER = "-----BEGIN " + "RSA PRIVATE" + " KEY-----"
JWT = "ey" + "J" + _rand(20) + ".ey" + "J" + _rand(30) + "." + _rand(25)
DB_PASSWORD = _rand(18)
