#!/usr/bin/env python3
"""Show TOTP codes from a Thetis security key (PC/SC).

Protocol worked out from Thetis Key Manager 1.1.20. Read-only: it only
sends SELECT, "list accounts" and "get TOTP code".

  pip install pyscard
"""
import argparse, struct, sys, time

AID = bytes.fromhex("f00000014f747001")     # Thetis OTP applet
DEBUG = False


class KeyError_(Exception):
    def __init__(self, sw):
        hints = {0x6FF9: "timed out waiting for the button",
                 0x6982: "the key wants a PIN/password, which this tool doesn't support"}
        super().__init__(f"key returned {sw:04x} {hints.get(sw, '')}".strip())
        self.sw = sw


def exchange(send, apdu):
    out = b""
    while True:
        if DEBUG:
            print(">", apdu.hex(), file=sys.stderr)
        resp = send(apdu)
        if DEBUG:
            print("<", resp.hex(), file=sys.stderr)
        out += resp[:-2]
        sw = int.from_bytes(resp[-2:], "big")
        if sw >> 8 == 0x61:
            apdu = bytes([0, 0xC0, 0, 0, sw & 0xFF])
            continue
        if sw != 0x9000:
            raise KeyError_(sw)
        return out


def command(p1, p2, data):
    return bytes([0x80, 0xC5, p1, p2, len(data)]) + data


def stamp(now):
    return struct.pack(">Q", int(now))


def parse_entry(buf, has_code=None):
    """Return (account, bytes used)."""
    kind, alg, period, digits, touch = struct.unpack_from(">BBHBB", buf, 0)
    pos = 6

    def field():
        nonlocal pos
        n = buf[pos]
        value = buf[pos + 1:pos + 1 + n]
        if len(value) != n:
            raise ValueError("truncated reply")
        pos += 1 + n
        return value

    first, second = field(), field()
    if has_code is None:                    # listing: code only if no touch
        has_code = kind == 1 and touch != 1
    code = field().decode("ascii", "replace") if has_code else None
    return {"totp": kind == 1, "touch": touch == 1, "period": period or 30,
            "first": first, "second": second, "code": code}, pos


def list_accounts(send, now):
    data, p2, payload = b"", 0, b"\x03" + stamp(now)
    while True:
        try:
            chunk = exchange(send, command(5, p2, payload))
        except KeyError_ as e:
            if e.sw == 0x6A83 and not data:  # no accounts
                return []
            raise
        if not chunk:
            break
        data += bytes([chunk[0] & 0x7F]) + chunk[1:]
        if not chunk[0] & 0x80:              # high bit = more to come
            break
        p2, payload = 1, stamp(now)
    accounts = []
    while data:
        account, used = parse_entry(data)
        accounts.append(account)
        data = data[used:]
    return accounts


def get_code(send, account, now):
    a, b = account["first"], account["second"]
    payload = b"\x01" + stamp(now) + bytes([len(a)]) + a + bytes([len(b)]) + b
    return parse_entry(exchange(send, command(5, 0, payload)), has_code=True)[0]["code"]


def select(send):
    exchange(send, bytes([0, 0xA4, 4, 0, len(AID)]) + AID)


def connect():
    from smartcard.System import readers
    for reader in readers():
        try:
            conn = reader.createConnection()
            conn.connect()

            def send(apdu, conn=conn):
                data, sw1, sw2 = conn.transmit(list(apdu))
                return bytes(data) + bytes([sw1, sw2])

            select(send)
            return send
        except Exception as e:
            print(f"{reader}: {e}", file=sys.stderr)
    sys.exit("No Thetis OTP applet found. Is the key plugged in? Does pcsc_scan see it?")


def label(a):
    return ":".join(x.decode(errors="replace") for x in (a["first"], a["second"]) if x)


def seconds_left(period):
    return period - int(time.time()) % period


def main():
    global DEBUG
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--debug", action="store_true",
                    help="print raw traffic (contains account names and codes)")
    DEBUG = ap.parse_args().debug
    send = connect()
    while True:
        select(send)
        accounts = list_accounts(send, time.time())
        print()
        if not accounts:
            print("No accounts found.")
        for n, a in enumerate(accounts, 1):
            if a["code"]:
                status = f"{a['code']}  ({seconds_left(a['period'])}s left)"
            else:
                status = "[touch needed]" if a["totp"] else "[HOTP, skipped]"
            print(f"{n:>3}. {label(a):<40} {status}")

        choice = input("\nNumber = get touch code, Enter = refresh, q = quit: ").strip()
        if choice.lower() == "q":
            return
        if not choice:
            continue
        if not (choice.isdigit() and 1 <= int(choice) <= len(accounts)):
            print("Invalid number.")
            continue
        a = accounts[int(choice) - 1]
        if not (a["totp"] and a["touch"]):
            print("That one doesn't need a touch.")
            continue
        print("Press the button on your key...")
        try:
            select(send)
            code = get_code(send, a, time.time())
            print(f"\n{label(a)}: {code}  ({seconds_left(a['period'])}s left)")
        except KeyError_ as e:
            print(f"Failed: {e}")
        input("Press Enter to continue ")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print()
    except (KeyError_, ValueError, IndexError, struct.error) as e:
        sys.exit(f"Error: {e}\nRun with --debug to see the raw reply.")
