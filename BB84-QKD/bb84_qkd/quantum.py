
import math
import secrets


def photon_loss_probability(distance_km, alpha_db_per_km=0.2):
    if not all(math.isfinite(x) and x >= 0 for x in (distance_km, alpha_db_per_km)):
        raise ValueError('Distance and attenuation must be finite and nonnegative')
    return 1 - 10 ** (-alpha_db_per_km * distance_km / 10)


def rand_bit():
    return secrets.randbelow(2)


def measure_bit(bit, prepared_basis, measurement_basis, rng):
    return bit if prepared_basis == measurement_basis else rng.randrange(2)
