import hashlib


def get_hash(data: str) -> str:
    return hashlib.md5(data.encode()).hexdigest()
