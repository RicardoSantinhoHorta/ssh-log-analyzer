from pathlib import Path

BLACKLIST_PATH = Path(__file__).resolve().parent.parent / "blacklist" / "ips_blacklist.txt"


def read_blacklist():
    if not BLACKLIST_PATH.exists():
        return set()

    with open(BLACKLIST_PATH, "r") as file:
        return {line.strip() for line in file if line.strip()}



def is_ip_blocked(ip):
    return ip in read_blacklist()


def block_ip(ip):
    if is_ip_blocked(ip):
        return False

    BLACKLIST_PATH.parent.mkdir(parents=True, exist_ok=True)

    with open(BLACKLIST_PATH, "a") as file:
        file.write(ip + "\n")

    return True