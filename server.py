import socket, threading, json, os

clients = {}
secret_key = None

# RSA ENCRYPT
def rsa_encrypt(msg_bytes, e, n):
    m = int.from_bytes(msg_bytes, 'big')
    c = pow(m, e, n)
    return c

def send_json(conn, data):
    conn.sendall((json.dumps(data) + "\n").encode())

def recv_json(conn):
    buffer = b""
    while not buffer.endswith(b"\n"):
        chunk = conn.recv(4096)
        if not chunk:
            return None
        buffer += chunk
    return json.loads(buffer.decode())

def handle_client(conn, addr):
    global secret_key
    try:
        reg = recv_json(conn)
        name, e, n = reg["name"], int(reg["e"]), int(reg["n"])
        clients[name] = {"conn": conn, "e": e, "n": n}
        print(f"[SERVER] {name} terhubung dari {addr}")

        # tunggu dua client
        while len(clients) < 2:
            pass

        if secret_key is None:
            secret_key = os.urandom(8)
            print(f"[SERVER] Secret key dibuat: {secret_key}")

        # kirim secret key terenkripsi via RSA
        c = rsa_encrypt(secret_key, e, n)
        send_json(conn, {"type": "KEY", "cipher": str(c)})
        print(f"[SERVER] Secret key dikirim ke {name}")
        conn.sendall(b"OK\n")

        # relay pesan antar client
        while True:
            data = conn.recv(4096)
            if not data:
                break
            for cname, info in clients.items():
                if info["conn"] != conn:
                    info["conn"].sendall(data)

    except Exception as e:
        print("[SERVER ERROR]:", e)
    finally:
        conn.close()
        print(f"[SERVER] Koneksi {addr} ditutup.")

def main():
    HOST = socket.gethostbyname(socket.gethostname())
    PORT = 5000
    print(f"[SERVER] Jalankan di IP {HOST}:{PORT}")

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen(2)
    print("[SERVER] Menunggu client...")

    while True:
        conn, addr = s.accept()
        threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()

if __name__ == "__main__":
    main()
