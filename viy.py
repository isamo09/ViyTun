#!/usr/bin/env python3
"""
Viy (Вий) — обфусцированный реверс-туннель (аналог rathole): веер по портам, мосты, щит звеньев, PFS.

  viy.py keygen
  viy.py server -c server.toml [--no-ui]
  viy.py client -c client.toml [--no-ui]
  viy.py bridge -c bridge.toml [--no-ui]

Зависимости: Python 3.11+, cryptography, rich
"""
import argparse, asyncio, base64, collections, datetime, functools, logging, os, random
import ipaddress, socket, ssl, struct, sys, tempfile, time, tomllib

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VERSION = 2
MAXDATA = 32768          # макс. полезных байт в одном кадре
WINDOW = 4 * 1024 * 1024  # окно flow-control на поток (≈ BDP 100 Мбит/с × 300 мс)
AUTH_SKEW = 120          # допустимый разброс часов, сек
SESSION_GRACE = 30       # сколько сервер держит сессию без единой линии

(T_AUTH, T_AUTHOK, T_OPEN, T_OPENED, T_DATA,
 T_FIN, T_RST, T_WND, T_PING, T_PONG, T_ACK) = range(1, 12)
HDR = struct.Struct(">BIHH")  # type, stream id, data len, pad len

log = logging.getLogger("viy")


# ───────────────────────────── утилиты ─────────────────────────────
def parse_ports(spec):
    out = []
    for part in str(spec).split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-")
            out += range(int(a), int(b) + 1)
        elif part:
            out.append(int(part))
    return sorted(set(out))


def hostport(s):
    h, p = s.rsplit(":", 1)
    return h.strip("[]"), int(p)


def human(n):
    n = float(n)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} PB"


def spark(vals, width=48):
    chars = "▁▂▃▄▅▆▇█"
    vals = list(vals)[-width:]
    m = max(vals) if vals and max(vals) > 0 else 1
    return "".join(chars[min(7, int(v / m * 7))] for v in vals)


# ───────────────────────────── криптография ─────────────────────────────
def derive(psk, salt, label):
    return HKDF(hashes.SHA256(), 32, salt, b"viy1 " + label).derive(psk)


class Crypt:
    """ChaCha20-Poly1305 со счётчиковым nonce (по одному на направление линии)."""
    def __init__(self, key):
        self.c = ChaCha20Poly1305(key)
        self.n = 0

    def _nonce(self):
        n = self.n.to_bytes(12, "little")
        self.n += 1
        return n

    def seal(self, b):
        return self.c.encrypt(self._nonce(), b, None)

    def open(self, b):
        return self.c.decrypt(self._nonce(), b, None)


def seal_frame(cr, t, sid, data=b"", pad=0):
    frame = HDR.pack(t, sid, len(data), pad) + data + (os.urandom(pad) if pad else b"")
    return cr.seal(struct.pack(">H", len(frame))) + cr.seal(frame)


async def read_frame(reader, cr, hdr=None):
    if hdr is None:
        hdr = await reader.readexactly(18)
    (L,) = struct.unpack(">H", cr.open(hdr))
    frame = cr.open(await reader.readexactly(L + 16))
    t, sid, dl, _pl = HDR.unpack_from(frame)
    return t, sid, frame[HDR.size:HDR.size + dl], 18 + L + 16


def pad_amount(mode):
    if mode == "off":
        return 0
    if mode == "heavy":
        return random.randint(0, 300) if random.random() < 0.6 else 0
    return random.randint(0, 64) if random.random() < 0.25 else 0


def new_eph():
    k = X25519PrivateKey.generate()
    return k, k.public_key().public_bytes_raw()


def rekey(priv, peer_pub, psk, salt_c, salt_s, label):
    """PFS: эфемерный X25519 + PSK → пара ключей (c2s, s2c). Утечка PSK не раскрывает записанный трафик."""
    shared = priv.exchange(X25519PublicKey.from_public_bytes(peer_pub))
    okm = HKDF(hashes.SHA256(), 64, salt_c + salt_s, b"viy2 rekey " + label).derive(shared + psk)
    return okm[:32], okm[32:]


_TARPITS = 0


async def tarpit(r, w):
    """Ответа не даём: читаем мусор 5–20 с и закрываем. Число тарпитов ограничено."""
    global _TARPITS
    if _TARPITS >= 256:
        w.close()
        return
    _TARPITS += 1
    try:
        end = time.time() + random.uniform(5, 20)
        while time.time() < end:
            if not await asyncio.wait_for(r.read(65536), max(0.1, end - time.time())):
                break
    except Exception:
        pass
    finally:
        _TARPITS -= 1
        w.close()


# ───────────── «щит» звена: отдельное шифрование каждого участка (клиент↔мост, мост↔сервер) ─────────────
class ShieldReader:
    def __init__(self, r, rx):
        self.r, self.rx, self.buf = r, rx, bytearray()

    async def _fill(self):
        _t, _s, data, _n = await read_frame(self.r, self.rx)
        self.buf += data

    async def readexactly(self, n):
        while len(self.buf) < n:
            await self._fill()
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    async def read(self, n=-1):
        if not self.buf:
            try:
                await self._fill()
            except asyncio.IncompleteReadError:
                return b""
        n = len(self.buf) if n < 0 else min(n, len(self.buf))
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out


class ShieldWriter:
    def __init__(self, w, tx, padding):
        self.w, self.tx, self.padding = w, tx, padding

    def write(self, data):
        mv = memoryview(data)
        for i in range(0, len(mv), MAXDATA):
            self.w.write(seal_frame(self.tx, T_DATA, 0, bytes(mv[i:i + MAXDATA]), pad_amount(self.padding)))

    async def drain(self):
        await self.w.drain()

    def close(self):
        self.w.close()

    def can_write_eof(self):
        return False

    def get_extra_info(self, k, d=None):
        return self.w.get_extra_info(k, d)


async def shield_connect(reader, writer, key, padding, timeout=10):
    """Инициатор звена (клиент → мост, мост → сервер/мост)."""
    salt = os.urandom(32)
    priv, pub = new_eph()
    tx = Crypt(derive(key, salt, b"hop-c2s"))
    hello = pub + struct.pack(">Q", int(time.time()))
    writer.write(salt + seal_frame(tx, T_AUTH, 0, hello, random.randint(64, 600)))
    await writer.drain()
    ssalt = await asyncio.wait_for(reader.readexactly(32), timeout)
    rx = Crypt(derive(key, salt + ssalt, b"hop-s2c"))
    t, _, spub, _ = await asyncio.wait_for(read_frame(reader, rx), timeout)
    if t != T_AUTHOK or len(spub) != 32:
        raise ConnectionError("shield")
    k1, k2 = rekey(priv, spub, key, salt, ssalt, b"hop")
    return ShieldReader(reader, Crypt(k2)), ShieldWriter(writer, Crypt(k1), padding)


async def shield_accept(reader, writer, salt, hdr, key, padding, seen):
    """Ответчик звена. salt и первые 18 байт (hdr) уже прочитаны вызывающим."""
    rx = Crypt(derive(key, salt, b"hop-c2s"))
    t, _, data, _ = await asyncio.wait_for(read_frame(reader, rx, hdr), 15)
    if t != T_AUTH or len(data) < 40:
        raise ValueError("shield hello")
    cpub = data[:32]
    (ts,) = struct.unpack(">Q", data[32:40])
    if abs(time.time() - ts) > AUTH_SKEW or salt in seen:
        raise ValueError("shield replay/skew")
    seen[salt] = time.time() + AUTH_SKEW * 2
    priv, pub = new_eph()
    ssalt = os.urandom(32)
    tx = Crypt(derive(key, salt + ssalt, b"hop-s2c"))
    writer.write(ssalt + seal_frame(tx, T_AUTHOK, 0, pub, random.randint(32, 200)))
    await writer.drain()
    k1, k2 = rekey(priv, cpub, key, salt, ssalt, b"hop")
    return ShieldReader(reader, Crypt(k1)), ShieldWriter(writer, Crypt(k2), padding)


# ───────────── встроенный SOCKS5 (выход в интернет с сервера) ─────────────
async def socks5_handler(allow_private, r, w):
    ur = uw = None
    try:
        ver, n = await asyncio.wait_for(r.readexactly(2), 15)
        if ver != 5:
            raise ValueError
        await r.readexactly(n)
        w.write(b"\x05\x00")
        ver, cmd, _, atyp = await r.readexactly(4)
        if atyp == 1:
            host = socket.inet_ntoa(await r.readexactly(4))
        elif atyp == 3:
            host = (await r.readexactly((await r.readexactly(1))[0])).decode()
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, await r.readexactly(16))
        else:
            raise ValueError
        (port,) = struct.unpack(">H", await r.readexactly(2))
        if cmd != 1:
            w.write(b"\x05\x07\x00\x01" + b"\0" * 6)
            raise ValueError
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
            ips = [ipaddress.ip_address(i[4][0]) for i in infos]
            if not allow_private and any(ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                                         or ip.is_multicast or ip.is_unspecified for ip in ips):
                raise PermissionError(host)
            ur, uw = await asyncio.wait_for(asyncio.open_connection(str(ips[0]), port), 10)
        except Exception as e:
            log.info("socks5: отказ %s:%d (%s)", host, port, type(e).__name__)
            w.write(b"\x05\x02\x00\x01" + b"\0" * 6 if isinstance(e, PermissionError)
                    else b"\x05\x05\x00\x01" + b"\0" * 6)
            await w.drain()
            return
        w.write(b"\x05\x00\x00\x01" + b"\0" * 6)
        await w.drain()

        async def pipe(a, b):
            try:
                while d := await a.read(65536):
                    b.write(d)
                    await b.drain()
            except Exception:
                pass

        tasks = [asyncio.create_task(pipe(r, uw)), asyncio.create_task(pipe(ur, w))]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for t in tasks:
            t.cancel()
    except Exception:
        pass
    finally:
        for x in (w, uw):
            try:
                if x:
                    x.close()
            except Exception:
                pass


def make_cert(cn):
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import serialization
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), False)
            .sign(key, hashes.SHA256()))
    d = tempfile.mkdtemp(prefix="viy-")
    cp, kp = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
    open(cp, "wb").write(cert.public_bytes(serialization.Encoding.PEM))
    open(kp, "wb").write(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    return cp, kp


def server_ssl(sec):
    cert, key = sec.get("tls_cert"), sec.get("tls_key")
    if not cert:
        cert, key = make_cert(sec.get("tls_sni", "www.example.com"))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert, key)
    return ctx


def client_ssl():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE   # аутентификация — по PSK внутри протокола
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx



# ───────────────────────────── линия (lane) ─────────────────────────────
PRIO = {T_ACK, T_WND, T_PING, T_PONG, T_OPEN, T_OPENED, T_RST, T_AUTHOK}
ACK_ALL = struct.pack(">I", 0xFFFFFFFF)
ERRN = {"TimeoutError": "таймаут", "ConnectionRefusedError": "отказ", "IncompleteReadError": "обрыв",
        "ConnectionResetError": "сброс", "InvalidTag": "ключ/DPI", "OSError": "сеть",
        "ConnectionError": "ошибка", "BrokenPipeError": "обрыв",
        "slow": "замедлен", "stall": "завис", "нестабилен": "нестабилен", "молчит": "молчит"}


class Ent:
    """Отправленный, но ещё не подтверждённый кадр (для ретрансмита на другой линии)."""
    __slots__ = ("t", "data", "lane", "sent", "n", "qb", "sacked")

    def __init__(self, t, data, lane):
        self.t, self.data, self.lane = t, data, lane
        self.sent, self.n, self.sacked = time.time(), 0, False
        self.qb = lane.qbytes if lane else 0


class Lane:
    """Одно TCP-соединение на одном порту. Все линии сессии равноправны: кадры потока
    «веером» уходят на самые свободные линии; если линия упала/замедлена — кадры переезжают."""
    def __init__(self, sess, reader, writer, tx, rx, port):
        self.sess, self.r, self.w, self.txc, self.rxc, self.port = sess, reader, writer, tx, rx, port
        self.prio, self.dq, self.qbytes = collections.deque(), collections.deque(), 0
        self.wake = asyncio.Event()
        self.alive = True
        self.born = self.last_rx = time.time()
        self.srtt = self.rtt = None
        self.ping_out = None
        self.degraded, self.degr_since, self.reason = False, 0.0, ""
        self.lat, self.age = None, 0.0
        self.tasks = []
        self.path = self.peer = self.via = ""
        self.tx_bytes = self.rx_bytes = 0
        self.tx_rate = self.rx_rate = 0.0
        self._ltx = self._lrx = 0

    def note(self, dt):
        """Образец реальной задержки доставки кадра по этой линии (по SACK/ACK)."""
        self.lat = dt if self.lat is None else (0.5 * dt + 0.5 * self.lat if dt > self.lat else 0.8 * self.lat + 0.2 * dt)

    def eff(self):
        """Оценка задержки линии, сек: максимум из ACK-латентности, возраста самого старого
        неподтверждённого кадра и ping-RTT. «Зарытая» в буферах/задушенная линия видна сразу."""
        return max(self.lat or 0.0, self.age, (self.srtt or 0.0) / 1000, 0.005)

    def cost(self):
        c = (self.qbytes + 16384) * max(1.0, self.eff() * 1000 / 50)
        if time.time() - self.born < 2:          # мягкий старт новой линии
            c *= 3
        return c * (8 if self.degraded else 1)

    def send(self, t, sid=0, data=b""):
        if not self.alive:
            return
        if t in PRIO:
            self.prio.append((t, sid, data))
        else:
            self.dq.append((t, sid, data))
            self.qbytes += len(data)
        self.wake.set()

    def pad_len(self, t, n):
        if t == T_AUTH:
            return random.randint(64, 600)
        return pad_amount(self.sess.app.padding)

    async def writer_loop(self):
        while True:
            if not (self.prio or self.dq):
                self.wake.clear()
                await self.wake.wait()
                continue
            parts, size = [], 0
            while self.prio:
                t, sid, data = self.prio.popleft()
                parts.append(seal_frame(self.txc, t, sid, data, self.pad_len(t, len(data))))
            while self.dq and size < 262144:
                t, sid, data = self.dq.popleft()
                self.qbytes -= len(data)
                size += len(data)
                parts.append(seal_frame(self.txc, t, sid, data, self.pad_len(t, len(data))))
                if self.prio:
                    break
            buf = b"".join(parts)
            self.w.write(buf)
            self.tx_bytes += len(buf)
            self.sess.app.total_tx += len(buf)
            await asyncio.wait_for(self.w.drain(), 20)     # порт «завис» → линия закрывается, кадры уедут на другие

    async def reader_loop(self):
        s = self.sess
        while True:
            t, sid, data, n = await read_frame(self.r, self.rxc)
            self.last_rx = time.time()
            self.rx_bytes += n
            s.app.total_rx += n
            if t == T_DATA or t == T_FIN:
                st = s.streams.get(sid)
                if st:
                    st.on_seq(struct.unpack_from(">I", data)[0], data[4:] if t == T_DATA else None)
                else:
                    self.send(T_ACK, sid, ACK_ALL)          # поток уже закрыт — пусть не ретранслирует
            elif t == T_ACK:
                st = s.streams.get(sid)
                if st:
                    st.on_ack(struct.unpack_from(">I", data)[0],
                              struct.unpack_from(f">{(len(data) - 4) // 4}I", data, 4))
            elif t == T_OPEN:
                asyncio.create_task(s.handle_open(self, sid, data.decode()))
            elif t == T_OPENED:
                st = s.streams.get(sid)
                if st and st.opened and not st.opened.done():
                    st.opened.set_result(True)
            elif t == T_RST:
                st = s.streams.get(sid)
                if st:
                    st.reset(remote=True)
            elif t == T_WND:
                st = s.streams.get(sid)
                if st:
                    st.window += struct.unpack(">I", data)[0]
                    st.wev.set()
            elif t == T_PING:
                self.send(T_PONG, 0, data)
            elif t == T_PONG:
                self.ping_out = None
                r = (time.time() - struct.unpack(">d", data)[0]) * 1000
                self.srtt = r if self.srtt is None else 0.7 * self.srtt + 0.3 * r
                self.rtt = self.srtt

    async def ping_loop(self):
        while True:
            await asyncio.sleep(random.uniform(2, 4))
            now = time.time()
            if now - self.last_rx > 25 or (self.ping_out and now - self.ping_out > 15):
                self.reason = "stall"
                raise ConnectionError("lane stall")
            if self.ping_out is None:
                self.ping_out = now
            self.send(T_PING, 0, struct.pack(">d", now))

    async def run(self):
        self.sess.lanes.append(self)
        self.tasks = [asyncio.create_task(c) for c in
                      (self.reader_loop(), self.writer_loop(), self.ping_loop())]
        try:
            done, _ = await asyncio.wait(self.tasks, return_when=asyncio.FIRST_COMPLETED)
            for t in done:
                if not t.cancelled() and t.exception() and not self.reason:
                    self.reason = type(t.exception()).__name__
        finally:
            self.close()

    def close(self, reason=""):
        if not self.alive:
            return
        self.alive = False
        self.reason = self.reason or reason
        try:
            self.w.close()
        except Exception:
            pass
        cur = asyncio.current_task()
        for t in self.tasks:
            if t is not cur:
                t.cancel()
        if self in self.sess.lanes:
            self.sess.lanes.remove(self)
        self.sess.last_lane_down = time.time()
        self.sess.on_lane_down(self)
        log.info("линия %s:%d закрыта%s", self.path, self.port, f" ({ERRN.get(self.reason, self.reason)})" if self.reason else "")


# ───────────────────────────── поток (stream) ─────────────────────────────
class Stream:
    """Логический TCP-поток. Кадры нумеруются и «веером» уходят по разным линиям;
    приёмник восстанавливает порядок, подтверждает (ACK), отправитель ретранслирует
    неподтверждённое на другие линии — поэтому смерть/замедление порта соединение не рвёт."""
    def __init__(self, sess, sid, svc, reader, writer):
        self.sess, self.sid, self.svc, self.r, self.w = sess, sid, svc, reader, writer
        self.window = WINDOW
        self.wev = asyncio.Event()
        self.wev.set()
        self.inq = asyncio.Queue()
        self.tx_seq, self.unacked = 0, {}
        self.rx_next, self.rx_buf, self.last_ack, self.ack_h = 0, {}, 0, None
        self.fin_sent = self.fin_rcvd = self.closed = False
        self.opened = self.open_lane = self.home = None
        self.tasks = []
        sess.streams[sid] = self
        st = sess.stats[svc]
        st["conns"] += 1
        st["active"] += 1

    # ---- отправка ----
    def open_send(self, exclude=None):
        lane = self.sess.pick_lane(exclude=exclude)
        self.open_lane = lane
        if lane:
            lane.send(T_OPEN, self.sid, self.svc.encode())

    def tx(self, t, data=b""):
        seq = self.tx_seq
        self.tx_seq += 1
        lane = self.sess.lane_for(self)
        self.unacked[seq] = Ent(t, data, lane)
        if lane:
            lane.send(t, self.sid, struct.pack(">I", seq) + data)

    def ctl(self, t, data):
        lane = self.sess.pick_lane()
        if lane:
            lane.send(t, self.sid, data)

    def start(self):
        self.tasks = [asyncio.create_task(self.pump_out()), asyncio.create_task(self.pump_in())]

    async def pump_out(self):
        try:
            while True:
                data = await self.r.read(MAXDATA)
                if not data:
                    break
                while self.window <= 0:
                    self.wev.clear()
                    await self.wev.wait()
                self.window -= len(data)
                self.tx(T_DATA, data)
                self.sess.stats[self.svc]["tx"] += len(data)
            self.tx(T_FIN)
            self.fin_sent = True
            self.check_done()
        except asyncio.CancelledError:
            raise
        except Exception:
            self.reset()

    async def pump_in(self):
        consumed = 0
        try:
            while True:
                data = await self.inq.get()
                if data is None:
                    if self.w.can_write_eof():
                        self.w.write_eof()
                    self.fin_rcvd = True
                    self.check_done()
                    return
                self.w.write(data)
                await self.w.drain()
                self.sess.stats[self.svc]["rx"] += len(data)
                consumed += len(data)
                if consumed >= WINDOW // 8:
                    self.ctl(T_WND, struct.pack(">I", consumed))
                    consumed = 0
        except asyncio.CancelledError:
            raise
        except Exception:
            self.reset()

    # ---- приём ----
    def on_seq(self, seq, data):
        if self.closed:
            return
        if seq < self.rx_next or seq in self.rx_buf:
            self.flush_ack(force=True)                    # дубликат: ACK мог потеряться
            return
        if seq - self.rx_next > 16384:
            return
        self.rx_buf[seq] = data
        while self.rx_next in self.rx_buf:
            self.inq.put_nowait(self.rx_buf.pop(self.rx_next))
            self.rx_next += 1
        if self.rx_next - self.last_ack >= 16:
            self.flush_ack()
        elif self.ack_h is None:
            self.ack_h = asyncio.get_running_loop().call_later(0.02, self.flush_ack)

    def flush_ack(self, force=False):
        if self.ack_h:
            self.ack_h.cancel()
            self.ack_h = None
        if self.closed:
            return
        if force or self.rx_next != self.last_ack or self.rx_buf:
            sacks = list(self.rx_buf)[-48:]                 # SACK: что пришло вне очереди
            self.ctl(T_ACK, struct.pack(f">I{len(sacks)}I", self.rx_next, *sacks))
            self.last_ack = self.rx_next

    def on_ack(self, ack, sacks=()):
        now = time.time()
        if ack >= 0xFFFFFFFF:
            self.unacked.clear()
        else:
            for seq in sacks:
                e = self.unacked.get(seq)
                if e and not e.sacked:
                    e.sacked = True
                    if e.n == 0 and e.lane:
                        e.lane.note(now - e.sent)
            done = []
            for seq in self.unacked:
                if seq < ack:
                    done.append(seq)
                else:
                    break
            for seq in done:
                e = self.unacked.pop(seq)
                if e.n == 0 and not e.sacked and e.lane:
                    e.lane.note(now - e.sent)
        self.check_done()

    def check_done(self):
        if self.fin_sent and self.fin_rcvd and not self.unacked and not self.closed:
            self._cleanup()

    def reset(self, remote=False):
        if self.closed:
            return
        if not remote:
            self.sess.send_rst(self.sid)
        self._cleanup(ack=False)

    def _cleanup(self, ack=True):
        if ack and self.rx_next != self.last_ack:
            self.ctl(T_ACK, struct.pack(">I", self.rx_next))
        self.closed = True
        if self.ack_h:
            self.ack_h.cancel()
        self.unacked.clear()
        self.rx_buf.clear()
        self.sess.streams.pop(self.sid, None)
        self.sess.stats[self.svc]["active"] -= 1
        try:
            self.w.close()
        except Exception:
            pass
        cur = asyncio.current_task()
        for t in self.tasks:
            if t is not cur:
                t.cancel()
        if self.opened and not self.opened.done():
            self.opened.set_result(False)


# ───────────────────────────── сессия ─────────────────────────────
class Session:
    def __init__(self, app, sid):
        self.app, self.id = app, sid
        self.lanes, self.streams, self.listeners, self.tasks = [], {}, [], []
        self.opening = set()
        self.next_sid = 1 if app.role == "client" else 2
        self.targets = {s["name"]: hostport(s["target"]) for s in app.services
                        if "target" in s and s["target"] != "socks5"}
        self.stats = {s["name"]: {"conns": 0, "active": 0, "tx": 0, "rx": 0, "state": "—"}
                      for s in app.services}
        self.started = time.time()
        self.last_lane_down = time.time()

    # ---- выбор линии ----
    def pick_lane(self, exclude=None):
        ls = [l for l in self.lanes if l.alive and l is not exclude]
        if not ls:
            return exclude if exclude and exclude.alive else None
        good = [l for l in ls if not l.degraded] or ls
        return min(good, key=lambda l: l.cost() * random.uniform(0.95, 1.05))

    def lane_for(self, st):
        if self.app.stripe:
            return self.pick_lane()
        h = st.home
        if h is None or not h.alive or h.degraded:
            h = st.home = self.pick_lane()
        return h

    def send_rst(self, sid):
        for l in sorted((l for l in self.lanes if l.alive), key=lambda l: l.cost())[:2]:
            l.send(T_RST, sid)

    # ---- ретрансмит / отказоустойчивость ----
    def resend(self, st, seq, ent):
        lane = self.pick_lane(exclude=ent.lane)
        if not lane:
            ent.lane = None
            return
        lane.send(ent.t, st.sid, struct.pack(">I", seq) + ent.data)
        ent.lane, ent.sent, ent.qb = lane, time.time(), lane.qbytes
        ent.n += 1

    def on_lane_down(self, lane):
        for st in list(self.streams.values()):
            for seq, ent in list(st.unacked.items()):
                if ent.lane is lane and not ent.sacked:
                    self.resend(st, seq, ent)
            if st.opened is not None and not st.opened.done() and st.open_lane is lane:
                st.open_send(exclude=lane)

    def evacuate(self, lane):
        """Забираем из очереди замедленной линии ещё не отправленные кадры и раздаём остальным."""
        if not self.pick_lane(exclude=lane) or self.pick_lane(exclude=lane) is lane:
            return
        items = list(lane.dq)
        lane.dq.clear()
        lane.qbytes = 0
        for t, sid, data in items:
            other = self.pick_lane(exclude=lane)
            other.send(t, sid, data)
            st = self.streams.get(sid)
            if st:
                ent = st.unacked.get(struct.unpack_from(">I", data)[0])
                if ent:
                    ent.lane, ent.qb = other, other.qbytes

    async def retx_loop(self):
        while True:
            await asyncio.sleep(0.2)
            if not self.lanes:
                continue
            now = time.time()
            ages = {}
            best = min((l.lat or (l.srtt or 50) / 1000) for l in self.lanes)
            for st in list(self.streams.values()):
                for seq, ent in list(st.unacked.items()):
                    if ent.sacked:
                        continue
                    ln = ent.lane
                    if ln is None or not ln.alive:
                        self.resend(st, seq, ent)
                        continue
                    age = now - ent.sent
                    if age > ages.get(ln, 0):
                        ages[ln] = age
                    rto = 0.4 if ln.degraded else max(0.8, 3 * (ln.lat or 0.05), 2 * best)
                    if age > rto * min(8, 2 ** ent.n):
                        self.resend(st, seq, ent)
            for l in self.lanes:
                l.age = max(ages.get(l, 0.0), l.age - 0.2)   # штраф за «застревание» затухает постепенно

    async def monitor(self):
        """Раз в секунду: замедленные/зажатые DPI линии → штраф, эвакуация очереди, закрытие."""
        while True:
            await asyncio.sleep(1)
            now = time.time()
            lanes = [l for l in self.lanes if l.alive]
            effs = {l: l.eff() for l in lanes}
            best = min(effs.values()) if effs else 0
            best_rate = max((l.tx_rate for l in lanes), default=0)
            for l in lanes:
                e = effs[l]
                deg = e > max(1.0, 4 * best)
                if l.qbytes > 128 * 1024 and l.tx_rate < max(32 * 1024, 0.05 * best_rate):
                    deg = True
                if deg:
                    if not l.degraded:
                        l.degraded, l.degr_since = True, now
                        log.warning("линия %s:%d замедлена (задержка %.1f с) — трафик уходит на другие порты",
                                    l.path, l.port, e)
                        self.evacuate(l)
                    elif (now - l.degr_since > 6 or e > 12) and len(lanes) > 1:
                        l.close("slow")
                else:
                    l.degraded = False
            if not self.lanes and self.streams and now - self.last_lane_down > 45 and self.app.role == "client":
                for st in list(self.streams.values()):
                    st.reset(remote=True)

    # ---- слушатели и открытие потоков ----
    async def start_listeners(self):
        self.tasks = [asyncio.create_task(self.retx_loop()), asyncio.create_task(self.monitor())]
        for sv in self.app.services:                 # target = "socks5": встроенный SOCKS5 (выход в интернет)
            if sv.get("target") == "socks5":
                srv = await asyncio.start_server(
                    functools.partial(socks5_handler, bool(sv.get("allow_private", False))), "127.0.0.1", 0)
                self.listeners.append(srv)
                self.targets[sv["name"]] = ("127.0.0.1", srv.sockets[0].getsockname()[1])
        for sv in self.app.services:
            if "bind" not in sv:
                continue
            h, p = hostport(sv["bind"])
            try:
                srv = await asyncio.start_server(
                    functools.partial(self.on_accept, sv["name"]), h, p, reuse_address=True, limit=1 << 18)
                self.listeners.append(srv)
                self.stats[sv["name"]]["state"] = "listening"
                log.info("сервис %s слушает %s:%d", sv["name"], h, p)
            except OSError as e:
                self.stats[sv["name"]]["state"] = f"ошибка: {e.strerror}"
                log.error("не удалось занять %s:%d (%s)", h, p, e.strerror)

    async def on_accept(self, name, reader, writer):
        if not self.lanes:
            writer.close()
            return
        sid = self.next_sid
        self.next_sid += 2
        st = Stream(self, sid, name, reader, writer)
        st.opened = asyncio.get_running_loop().create_future()
        st.open_send()
        ok = False
        for _ in range(4):                            # OPEN можно повторить на другой линии
            try:
                ok = await asyncio.wait_for(asyncio.shield(st.opened), 4)
                break
            except asyncio.TimeoutError:
                st.open_send(exclude=st.open_lane)
        if ok:
            st.start()
        else:
            st.reset()

    async def handle_open(self, lane, sid, name):
        if sid in self.streams:                       # повторный OPEN: OPENED мог потеряться
            l = lane if lane.alive else self.pick_lane()
            if l:
                l.send(T_OPENED, sid)
            return
        if sid in self.opening:
            return
        tgt = self.targets.get(name)
        if not tgt:
            lane.send(T_RST, sid)
            return
        self.opening.add(sid)
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(*tgt, limit=1 << 18), 10)
        except Exception:
            self.opening.discard(sid)
            l = lane if lane.alive else self.pick_lane()
            if l:
                l.send(T_RST, sid)
            return
        self.opening.discard(sid)
        st = Stream(self, sid, name, r, w)
        l = lane if lane.alive else self.pick_lane()
        if l:
            l.send(T_OPENED, sid)
        st.start()

    async def close(self):
        for t in self.tasks:
            t.cancel()
        for l in list(self.lanes):
            l.close()
        for s in self.listeners:
            s.close()
        for st in list(self.streams.values()):
            st.reset(remote=True)


# ───────────────────────────── приложение ─────────────────────────────
class App:
    role = "?"

    def __init__(self, cfg):
        self.cfg = cfg
        sec = cfg[self.role]
        self.psk = base64.b64decode(sec["psk"]) if sec.get("psk") else b""
        self.ports = parse_ports(sec.get("ports", ""))
        if self.role in ("server", "client") and not sec.get("psk"):
            raise KeyError("psk")                  # без ключа не стартуем
        if self.role != "client" and not self.ports:
            raise KeyError("ports")
        self.conns = []
        self.padding = sec.get("padding", "light")
        self.stripe = bool(sec.get("stripe", True))
        self.transport = sec.get("transport", "raw")
        self.services = cfg.get("service", [])
        self.session = None
        self.total_tx = self.total_rx = 0
        self.hist_tx = collections.deque([0] * 60, maxlen=60)
        self.hist_rx = collections.deque([0] * 60, maxlen=60)
        self.started = time.time()
        self.logs = collections.deque(maxlen=200)

    async def sampler(self):
        ltx = lrx = 0
        while True:
            await asyncio.sleep(1)
            self.hist_tx.append(self.total_tx - ltx)
            self.hist_rx.append(self.total_rx - lrx)
            ltx, lrx = self.total_tx, self.total_rx
            if self.session:
                for l in self.session.lanes:
                    l.tx_rate, l.rx_rate = l.tx_bytes - l._ltx, l.rx_bytes - l._lrx
                    l._ltx, l._lrx = l.tx_bytes, l.rx_bytes
            for c in self.conns:
                c["rtx"], c["rrx"] = c["tx"] - c["_tx"], c["rx"] - c["_rx"]
                c["_tx"], c["_rx"] = c["tx"], c["rx"]

    # ---------- общие хелперы протокола ----------
    async def run(self, ui):
        tasks = [asyncio.create_task(self.sampler()), asyncio.create_task(self.main())]
        if ui:
            tasks.append(asyncio.create_task(Dashboard(self).run()))
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)


class Server(App):
    role = "server"

    def __init__(self, cfg):
        super().__init__(cfg)
        self.host = cfg["server"].get("listen", "0.0.0.0")
        self.port_state = {}
        self.seen = {}
        self.lock = asyncio.Lock()
        hk = list(cfg["server"].get("hop_keys", []))
        if cfg["server"].get("hop_key"):
            hk.append(cfg["server"]["hop_key"])
        self.candidates = [("direct", self.psk, b"c2s")] + [("hop", base64.b64decode(k), b"hop-c2s") for k in hk]
        self.ssl = server_ssl(cfg["server"]) if self.transport == "tls" else None

    async def main(self):
        for p in self.ports:
            try:
                kw = {"ssl": self.ssl, "ssl_handshake_timeout": 10} if self.ssl else {}
                kw["limit"] = 1 << 20
                await asyncio.start_server(self.handle, self.host, p, reuse_address=True, **kw)
                self.port_state[p] = "listening"
            except OSError as e:
                self.port_state[p] = f"ошибка: {e.strerror}"
                log.warning("порт %d недоступен: %s", p, e.strerror)
        ok = [p for p, s in self.port_state.items() if s == "listening"]
        if not ok:
            log.error("ни один порт не открыт")
            return
        log.info("сервер слушает %d из %d портов", len(ok), len(self.ports))
        while True:
            await asyncio.sleep(2)
            now = time.time()
            self.seen = {k: v for k, v in self.seen.items() if v > now}
            s = self.session
            if s and not s.lanes and now - s.last_lane_down > SESSION_GRACE:
                log.info("сессия закрыта (нет линий)")
                await s.close()
                self.session = None

    async def handle(self, r, w):
        port = w.get_extra_info("sockname")[1]
        peer = w.get_extra_info("peername")
        via, pre = "", None
        try:
            salt = await asyncio.wait_for(r.readexactly(32), 15)
            hdr = await asyncio.wait_for(r.readexactly(18), 15)
            kind = None
            for name, key, label in self.candidates:       # определяем: клиент напрямую или мост (по тегу AEAD)
                try:
                    Crypt(derive(key, salt, label)).open(hdr)
                    kind = (name, key)
                    break
                except InvalidTag:
                    continue
            if not kind:
                raise ValueError("unknown key")
            if kind[0] == "hop":
                r, w = await shield_accept(r, w, salt, hdr, kind[1], self.padding, self.seen)
                via = "мост"
            else:
                pre = (salt, hdr)
        except Exception:
            log.debug("отказ от %s на :%d — тарпит", peer, port)
            await tarpit(r, w)
            return
        await self.serve_lane(r, w, port, peer, via, pre)

    async def serve_lane(self, r, w, port, peer, via, pre):
        try:
            if pre:
                salt, hdr = pre
            else:
                salt, hdr = await asyncio.wait_for(r.readexactly(32), 15), None
            rx = Crypt(derive(self.psk, salt, b"c2s"))
            t, _, data, _ = await asyncio.wait_for(read_frame(r, rx, hdr), 15)
            ver, ts, sid, _idx = struct.unpack(">BQ16sH", data[:27])
            cpub = data[27:59]
            if (t != T_AUTH or ver != VERSION or len(cpub) != 32
                    or abs(time.time() - ts) > AUTH_SKEW or salt in self.seen):
                raise ValueError
            self.seen[salt] = time.time() + AUTH_SKEW * 2
        except Exception:
            log.debug("отказ (lane) от %s на :%d — тарпит", peer, port)
            await tarpit(r, w)
            return
        priv, pub = new_eph()
        ssalt = os.urandom(32)
        tx = Crypt(derive(self.psk, salt + ssalt, b"s2c"))
        w.write(ssalt + seal_frame(tx, T_AUTHOK, 0, pub, random.randint(32, 200)))
        await w.drain()
        k1, k2 = rekey(priv, cpub, self.psk, salt, ssalt, b"lane")   # PFS-ключи линии
        rx, tx = Crypt(k1), Crypt(k2)
        async with self.lock:
            if not self.session or self.session.id != sid:
                if self.session:
                    await self.session.close()
                self.session = Session(self, sid)
                await self.session.start_listeners()
            sess = self.session
        lane = Lane(sess, r, w, tx, rx, port)
        lane.peer, lane.via = peer[0], via
        log.info("линия принята на :%d от %s%s", port, peer[0], " (через мост)" if via else "")
        await lane.run()


class Client(App):
    """Клиент держит линии по нескольким ПУТЯМ: прямо к серверу и/или через мосты.
    По умолчанию — по линии на КАЖДЫЙ порт всех путей (до 64): максимум одновременно активных портов.
    Медленный/зажатый/заблокированный порт получает штраф, его линия заменяется линией на другом порту."""
    role = "client"

    def __init__(self, cfg):
        super().__init__(cfg)
        sec = cfg["client"]
        self.sid = os.urandom(16)
        self.direct = sec.get("direct", "always")      # always | fallback | never
        self.paths = {}
        if self.direct != "never":
            self.paths["direct"] = self._path("direct", sec["server"], self.ports, sec,
                                              sec.get("direct_weight", 1.0))
        for b in cfg.get("bridge", []):
            if b.get("enabled", True):
                name = b.get("name", b["host"])
                self.paths[name] = self._path(name, b["host"], parse_ports(b["ports"]), b,
                                              b.get("weight", 1.0))
        if not self.paths:
            raise SystemExit("нет путей: включите direct или добавьте [[bridge]]")
        total = sum(len(p["ports"]) for p in self.paths.values())
        self.n_lanes = int(sec.get("lanes", min(64, total)))
        self.connect_timeout = float(sec.get("connect_timeout", 4))
        self.health = {(n, p): {"fails": 0, "next": 0.0, "err": ""}
                       for n, pa in self.paths.items() for p in pa["ports"]}
        self.connecting = collections.Counter()
        self.attempts = []
        self._ctx = client_ssl()
        self.fallback_delay = float(sec.get("fallback_delay", 5))
        self.last_bridge_ok = time.time()

    def _path(self, name, host, ports, sec, weight):
        tls = sec.get("transport", "raw") == "tls"
        shield = name != "direct" and sec.get("shield", True)       # на прямом пути звена-посредника нет
        key = base64.b64decode(sec["key"]) if sec.get("key") else b""
        if shield and not key:
            raise SystemExit(f"мост «{name}»: нужен key (или shield = false)")
        return {"name": name, "host": host, "ports": ports, "weight": max(float(weight), 0.01),
                "tls": tls, "sni": sec.get("tls_sni", "www.example.com"), "shield": shield, "key": key}

    def lanes_on(self, ep):
        return sum(1 for l in self.session.lanes if (l.path, l.port) == ep) + self.connecting[ep]

    def path_load(self, name):
        return (sum(1 for l in self.session.lanes if l.path == name)
                + sum(c for (n, _), c in self.connecting.items() if n == name))

    def choose(self, now):
        bridges_up = any(l.path != "direct" for l in self.session.lanes)
        if bridges_up:
            self.last_bridge_ok = now
        avail = {}
        for n, pa in self.paths.items():
            if n == "direct" and self.direct == "fallback" and now - self.last_bridge_ok < self.fallback_delay:
                continue
            c = [p for p in pa["ports"] if self.health[(n, p)]["next"] <= now]
            if c:
                avail[n] = c
        if not avail:
            return None
        n = min(avail, key=lambda k: (self.path_load(k) / self.paths[k]["weight"], random.random()))
        cnt = {p: self.lanes_on((n, p)) for p in avail[n]}
        m = min(cnt.values())
        return n, random.choice([p for p in avail[n] if cnt[p] == m])

    async def main(self):
        self.session = Session(self, self.sid)
        await self.session.start_listeners()
        while True:
            now = time.time()
            lanes = self.session.lanes
            # попытки, висящие дольше 1.5 с, не занимают слот: параллельно пробуем другой порт («хеджирование»)
            fresh = sum(1 for a in self.attempts if now - a[1] < 1.5)
            for _ in range(max(0, self.n_lanes - len(lanes) - fresh)):
                ep = self.choose(now)
                if not ep:
                    break
                self.connecting[ep] += 1
                rec = [ep, now]
                self.attempts.append(rec)
                asyncio.create_task(self.lane_task(ep, rec))
            if len(lanes) > self.n_lanes:                # лишние (из-за хеджирования) — гасим самую плохую простаивающую
                idle = [l for l in lanes if l.qbytes < 4096]
                if idle:
                    max(idle, key=lambda l: (l.degraded, l.srtt or 0)).close("trim")
            await asyncio.sleep(0.5)

    def penalize(self, h, err):
        h["fails"] += 1
        h["err"] = err
        h["next"] = time.time() + min(30, 2 ** h["fails"]) + random.uniform(0, 1.5)

    async def lane_task(self, ep, rec):
        name, port = ep
        pa, h = self.paths[name], self.health[ep]
        w = None
        try:
            await asyncio.sleep(random.uniform(0, 0.2))
            r, w = await asyncio.wait_for(asyncio.open_connection(
                pa["host"], port, ssl=self._ctx if pa["tls"] else None,
                server_hostname=pa["sni"] if pa["tls"] else None, limit=1 << 20), self.connect_timeout)
            if pa["shield"]:                                   # отдельный слой шифрования участка «клиент ↔ мост»
                r, w = await shield_connect(r, w, pa["key"], self.padding, timeout=6)
            salt = os.urandom(32)
            priv, pub = new_eph()
            tx = Crypt(derive(self.psk, salt, b"c2s"))
            auth = struct.pack(">BQ16sH", VERSION, int(time.time()), self.sid, 0) + pub
            w.write(salt + seal_frame(tx, T_AUTH, 0, auth, random.randint(64, 600)))
            await w.drain()
            ssalt = await asyncio.wait_for(r.readexactly(32), 6)
            rx = Crypt(derive(self.psk, salt + ssalt, b"s2c"))
            t, _, spub, _ = await asyncio.wait_for(read_frame(r, rx), 6)
            if t != T_AUTHOK or len(spub) != 32:
                raise ConnectionError("auth")
            k1, k2 = rekey(priv, spub, self.psk, salt, ssalt, b"lane")   # PFS-ключи линии (сквозные до сервера)
            tx, rx = Crypt(k1), Crypt(k2)
        except Exception as e:
            if w:
                w.close()
            self.penalize(h, type(e).__name__)
            log.warning("%s:%d недоступен (%s), следующая попытка через %.0f с",
                        name, port, ERRN.get(h["err"], h["err"]), max(0, h["next"] - time.time()))
            return
        finally:
            self.connecting[ep] -= 1
            if rec in self.attempts:
                self.attempts.remove(rec)
        lane = Lane(self.session, r, w, tx, rx, port)
        lane.path, lane.peer = name, name
        log.info("линия поднята: %s:%d", name, port)
        await lane.run()
        life = time.time() - lane.born
        if lane.reason in ("slow", "stall") or life < 10:     # порт режут/душат — уходим на другие
            self.penalize(h, lane.reason or "нестабилен")
        else:
            if life > 30:
                h["fails"], h["err"] = 0, ""
            h["next"] = max(h["next"], time.time() + random.uniform(0.5, 2))


class Bridge(App):
    """Мост. Участки «клиент↔мост» и «мост↔сервер» шифруются НЕЗАВИСИМО (щит звена, свои ключи, PFS),
    поэтому байты на входе и выходе моста не совпадают. Внутри — сквозная линия «клиент↔сервер»,
    её ключей мост не знает. Upstream может быть другим мостом (цепочки)."""
    role = "bridge"

    def __init__(self, cfg):
        super().__init__(cfg)
        sec = cfg["bridge"]
        self.host = sec.get("listen", "0.0.0.0")
        self.port_state = {}
        self.ssl = server_ssl(sec) if self.transport == "tls" else None
        self.up_host = sec["upstream"]
        self.up_ports = parse_ports(sec["upstream_ports"])
        self.up_tls = sec.get("upstream_transport", "raw") == "tls"
        self.up_sni = sec.get("upstream_sni", "www.example.com")
        self.shield = sec.get("shield", True)
        self.key = base64.b64decode(sec["key"]) if sec.get("key") else b""
        self.up_key = base64.b64decode(sec["upstream_key"]) if sec.get("upstream_key") else b""
        if self.shield and not (self.key and self.up_key):
            raise SystemExit("мосту нужны key и upstream_key (или shield = false — тогда только сквозное шифрование)")
        self.seen = {}
        self._ctx = client_ssl()
        self.up_health = {p: {"fails": 0, "next": 0.0, "err": ""} for p in self.up_ports}
        self.up_active = collections.Counter()
        self.in_active = collections.Counter()

    async def main(self):
        for p in self.ports:
            try:
                kw = {"ssl": self.ssl, "ssl_handshake_timeout": 10} if self.ssl else {}
                kw["limit"] = 1 << 20
                await asyncio.start_server(self.handle, self.host, p, reuse_address=True, **kw)
                self.port_state[p] = "listening"
            except OSError as e:
                self.port_state[p] = f"ошибка: {e.strerror}"
                log.warning("порт %d недоступен: %s", p, e.strerror)
        ok = [p for p, s in self.port_state.items() if s == "listening"]
        if not ok:
            log.error("ни один порт не открыт")
            return
        log.info("мост слушает %d из %d портов → %s (щит: %s)", len(ok), len(self.ports),
                 self.up_host, "вкл" if self.shield else "выкл")
        while True:
            await asyncio.sleep(30)
            now = time.time()
            self.seen = {k: v for k, v in self.seen.items() if v > now}

    async def dial(self):
        tried = set()
        for _ in range(min(4, len(self.up_ports))):
            now = time.time()
            c = [p for p in self.up_ports if p not in tried and self.up_health[p]["next"] <= now]
            if not c:                       # все в бэкоффе — пробуем хоть что-то
                c = [p for p in self.up_ports if p not in tried]
            if not c:
                return None
            m = min(self.up_active[p] for p in c)
            p = random.choice([q for q in c if self.up_active[q] == m])
            tried.add(p)
            h = self.up_health[p]
            uw = None
            try:
                ur, uw = await asyncio.wait_for(asyncio.open_connection(
                    self.up_host, p, ssl=self._ctx if self.up_tls else None,
                    server_hostname=self.up_sni if self.up_tls else None, limit=1 << 20), 3)
                if self.shield:
                    ur, uw = await shield_connect(ur, uw, self.up_key, self.padding, timeout=4)
                h["fails"], h["err"] = 0, ""
                return ur, uw, p
            except Exception as e:
                if uw:
                    uw.close()
                h["fails"] += 1
                h["err"] = type(e).__name__
                h["next"] = time.time() + min(30, 2 ** h["fails"]) + random.uniform(0, 1.5)
                log.warning("upstream :%d недоступен (%s)", p, h["err"])
        return None

    async def handle(self, r, w):
        in_port = w.get_extra_info("sockname")[1]
        peer = w.get_extra_info("peername")[0]
        if self.shield:
            try:                            # сначала проверяем клиента; без верного ключа молчим и upstream не трогаем
                salt = await asyncio.wait_for(r.readexactly(32), 15)
                hdr = await asyncio.wait_for(r.readexactly(18), 15)
                r, w = await shield_accept(r, w, salt, hdr, self.key, self.padding, self.seen)
            except Exception:
                await tarpit(r, w)
                return
        up = await self.dial()
        if not up:
            w.close()
            return
        ur, uw, p = up
        c = {"in": in_port, "up": p, "peer": peer, "tx": 0, "rx": 0, "t0": time.time(),
             "rtx": 0, "rrx": 0, "_tx": 0, "_rx": 0}
        self.conns.append(c)
        self.in_active[in_port] += 1
        self.up_active[p] += 1
        log.info("%s :%d → сервер :%d", peer, in_port, p)

        async def pipe(src, dst, key):
            try:
                while d := await src.read(262144):
                    dst.write(d)
                    c[key] += len(d)
                    if key == "tx":
                        self.total_tx += len(d)
                    else:
                        self.total_rx += len(d)
                    await dst.drain()
            except Exception:
                pass

        tasks = [asyncio.create_task(pipe(r, uw, "tx")), asyncio.create_task(pipe(ur, w, "rx"))]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for t in tasks:
                t.cancel()
            for x in (w, uw):
                try:
                    x.close()
                except Exception:
                    pass
            if c["rx"] == 0 and time.time() - c["t0"] < 15:      # upstream-порт «молчит» — штраф
                h = self.up_health[p]
                h["fails"] += 1
                h["err"] = "молчит"
                h["next"] = time.time() + min(30, 2 ** h["fails"]) + random.uniform(0, 1.5)
            self.conns.remove(c)
            self.in_active[in_port] -= 1
            self.up_active[p] -= 1


# ───────────────────────────── панель ─────────────────────────────
class _Buf(logging.Handler):
    def __init__(self, dq):
        super().__init__()
        self.dq = dq

    def emit(self, rec):
        self.dq.append((time.strftime("%H:%M:%S"), rec.levelname, rec.getMessage()))


class Dashboard:
    def __init__(self, app):
        self.app = app

    @staticmethod
    def _tbl(cols):
        from rich.table import Table
        t = Table(expand=True, border_style="grey37", header_style="bold")
        for c, j in cols:
            t.add_column(c, justify=j)
        return t

    @staticmethod
    def _fail_text(h):
        from rich.text import Text
        rem = h["next"] - time.time()
        return Text(f"✖ {ERRN.get(h['err'], h['err'])}" + (f" · повтор {rem:.0f}с" if rem >= 1 else " · повтор…"), "red")

    @staticmethod
    def _agg(ls):
        rtts = [l.rtt for l in ls if l.rtt]
        return (str(len(ls)), human(sum(l.qbytes for l in ls)),
                human(sum(l.tx_rate for l in ls)) + "/s", human(sum(l.rx_rate for l in ls)) + "/s",
                f"{min(rtts):.0f} мс" if rtts else "—")

    def render(self):
        from rich.console import Group
        from rich.panel import Panel
        from rich.text import Text
        a, s = self.app, self.app.session
        up = int(time.time() - a.started)
        lanes = s.lanes if s else []
        L, R = "right", "left"
        head = Text.assemble(
            ("  ◈ VIY ", "bold magenta"), ("(Вий) ", "magenta"), (f"· {a.role} ", "bold cyan"),
            (f"· {a.transport}{' +shield' if getattr(a, 'shield', False) else ''} ", "dim"),
            (f"· uptime {up // 3600:02d}:{up % 3600 // 60:02d}:{up % 60:02d} ", "dim"),
            *(((f"· соединений {len(a.conns)}", "green" if a.conns else "yellow"),)
              if a.role == "bridge" else
              ((f"· линий {len(lanes)} ", "green" if lanes else "red"),
               (f"· потоков {len(s.streams) if s else 0}", "yellow"))))
        parts = [Panel(head, border_style="magenta")]

        if a.role == "bridge":
            t = self._tbl([("Вход: порт", L), ("Состояние", R), ("Соединений", L), ("↑ к серверу", L), ("↓ к клиентам", L)])
            for p in a.ports:
                st = a.port_state.get(p, "…")
                state = Text("● слушает", "green") if st == "listening" else Text("✖ " + st, "red")
                cs = [c for c in a.conns if c["in"] == p]
                t.add_row(str(p), state, str(len(cs)), human(sum(c["rtx"] for c in cs)) + "/s",
                          human(sum(c["rrx"] for c in cs)) + "/s")
            o = self._tbl([("Выход: порт", L), ("Состояние", R), ("Соединений", L), ("Ошибок", L)])
            for p in a.up_ports:
                h = a.up_health[p]
                state = (self._fail_text(h) if h["fails"]
                         else Text("● ok" if a.up_active[p] else "○ свободен", "green" if a.up_active[p] else "dim"))
                o.add_row(str(p), state, str(a.up_active[p]), str(h["fails"]))
            parts += [Panel(t, title="Вход (клиенты)", border_style="cyan"),
                      Panel(o, title=f"Выход → {a.up_host}", border_style="blue")]
        else:
            if a.role == "client":
                pt = self._tbl([("Путь", R), ("Адрес", R), ("Защита", R), ("Вес", L), ("Портов ok", L), ("Линий", L),
                                ("Очередь", L), ("↑", L), ("↓", L), ("RTT", L)])
                for n, pa in a.paths.items():
                    ls = [l for l in lanes if l.path == n]
                    okp = sum(1 for p in pa["ports"] if a.health[(n, p)]["fails"] == 0)
                    g = self._agg(ls)
                    pt.add_row(Text(n, "bold yellow" if n != "direct" else "bold green"),
                               pa["host"], " + ".join(x for x in ("shield" if pa["shield"] else "", "tls" if pa["tls"] else "", "e2e+pfs") if x),
                               f"{pa['weight']:g}",
                               f"{okp}/{len(pa['ports'])}", *g)
                parts.append(Panel(pt, title="Пути (прямо / через мосты)", border_style="yellow"))
                t = self._tbl([("Путь", R), ("Порт", L), ("Состояние", R), ("Линий", L), ("Очередь", L),
                               ("↑", L), ("↓", L), ("RTT", L)])
                for (n, p), h in a.health.items():
                    ls = [l for l in lanes if l.path == n and l.port == p]
                    if ls:
                        state = Text("◐ замедлен", "yellow") if any(l.degraded for l in ls) else Text("● активен", "green")
                    elif h["fails"]:
                        state = self._fail_text(h)
                    else:
                        state = Text("○ ожидание", "yellow")
                    t.add_row(n, str(p), state, *self._agg(ls))
                parts.append(Panel(t, title="Порты", border_style="cyan"))
            else:
                t = self._tbl([("Порт", L), ("Состояние", R), ("Линий", L), ("Очередь", L), ("↑", L), ("↓", L), ("RTT", L)])
                for p in a.ports:
                    st = a.port_state.get(p, "…")
                    state = Text("● слушает", "green") if st == "listening" else Text("✖ " + st, "red")
                    t.add_row(str(p), state, *self._agg([l for l in lanes if l.port == p]))
                parts.append(Panel(t, title="Порты диапазона", border_style="cyan"))
                src = self._tbl([("Источник (клиент / мост)", R), ("Линий", L), ("Очередь", L), ("↑", L), ("↓", L), ("RTT", L)])
                for ip, via in sorted({(l.peer, l.via) for l in lanes}):
                    src.add_row(ip + (" (мост)" if via else ""),
                                *self._agg([l for l in lanes if (l.peer, l.via) == (ip, via)]))
                parts.append(Panel(src, title="Источники линий", border_style="yellow"))
            sv = self._tbl([("Сервис", R), ("Режим", R), ("Адрес", R), ("Статус", R), ("Активно", L),
                            ("Всего", L), ("↑", L), ("↓", L)])
            for x in a.services:
                st = s.stats[x["name"]] if s else {"conns": 0, "active": 0, "tx": 0, "rx": 0, "state": "—"}
                listen = "bind" in x
                sv.add_row(x["name"], "слушаю" if listen else "подключаюсь", x.get("bind") or x.get("target"),
                           Text(st["state"] if listen else "готов", "green"),
                           str(st["active"]), str(st["conns"]), human(st["tx"]), human(st["rx"]))
            parts.append(Panel(sv, title="Сервисы", border_style="blue"))

        tr = Text.assemble(
            ("↑ ", "cyan"), (spark(a.hist_tx), "cyan"), f"  {human(a.hist_tx[-1])}/s  всего {human(a.total_tx)}\n",
            ("↓ ", "green"), (spark(a.hist_rx), "green"), f"  {human(a.hist_rx[-1])}/s  всего {human(a.total_rx)}")
        colors = {"WARNING": "yellow", "ERROR": "red", "INFO": "white", "DEBUG": "dim"}
        lg = Text()
        for ts, lvl, msg in list(a.logs)[-7:]:
            lg.append(f"{ts} ", "dim")
            lg.append(msg + "\n", colors.get(lvl, "white"))
        parts += [Panel(tr, title="Трафик (60 с)", border_style="green"),
                  Panel(lg, title="Журнал", border_style="grey37", height=9)]
        return Group(*parts)

    async def run(self):
        from rich.live import Live
        with Live(self.render(), refresh_per_second=4, screen=True) as live:
            while True:
                live.update(self.render())
                await asyncio.sleep(0.25)


# ───────────────────────────── main ─────────────────────────────
def main():
    ap = argparse.ArgumentParser(prog="viy")
    sub = ap.add_subparsers(dest="cmd", required=True)
    kg = sub.add_parser("keygen", help="сгенерировать ключ(и)")
    kg.add_argument("-n", type=int, default=1, help="сколько ключей")
    for n in ("server", "client", "bridge"):
        p = sub.add_parser(n)
        p.add_argument("-c", "--config", required=True)
        p.add_argument("--no-ui", action="store_true")
        p.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    if args.cmd == "keygen":
        for _ in range(args.n):
            print(base64.b64encode(os.urandom(32)).decode())
        return
    cfg = tomllib.load(open(args.config, "rb"))
    if os.stat(args.config).st_mode & 0o044:
        print(f"! конфиг {args.config} доступен другим пользователям (в нём ключи): chmod 600", file=sys.stderr)
    try:
        app = {"server": Server, "client": Client, "bridge": Bridge}[args.cmd](cfg)
    except KeyError as e:
        sys.exit(f"Ошибка конфига: нет параметра {e} (секция [{args.cmd}])")
    except ValueError:
        sys.exit("Ошибка конфига: ключ должен быть base64 от `viy keygen` (замените ВСТАВЬТЕ_... на реальные ключи)")
    log.setLevel(logging.DEBUG if args.verbose else logging.INFO)
    log.addHandler(_Buf(app.logs))
    if args.no_ui:
        logging.basicConfig(format="%(asctime)s %(levelname)s %(message)s", level=logging.INFO)
    try:
        import uvloop
        uvloop.install()
    except ImportError:
        pass
    try:
        asyncio.run(app.run(not args.no_ui))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
