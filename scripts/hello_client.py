"""P1 hello client: connect via adb forward, read length-prefixed JSON hello."""
import json, os, socket, struct, sys, time

def main():
    os.makedirs("lab-output", exist_ok=True)
    deadline = time.time() + 60
    last = None
    while time.time() < deadline:
        try:
            s = socket.create_connection(("127.0.0.1", 27183), timeout=5)
            hdr = b""
            while len(hdr) < 4:
                chunk = s.recv(4 - len(hdr))
                if not chunk:
                    raise ConnectionError("closed while reading header")
                hdr += chunk
            n = struct.unpack(">I", hdr)[0]
            data = b""
            while len(data) < n:
                chunk = s.recv(n - len(data))
                if not chunk:
                    raise ConnectionError("closed while reading hello")
                data += chunk
            hello = data.decode()
            print("DYNAHOOK_HELLO " + hello, flush=True)
            json.loads(hello)
            open("lab-output/hello.json", "w").write(hello)
            return 0
        except Exception as e:
            last = e
            time.sleep(2)
    print(f"DYNAHOOK_HELLO_FAILED no hello within 60s: {last}", flush=True)
    return 1

if __name__ == "__main__":
    sys.exit(main())
