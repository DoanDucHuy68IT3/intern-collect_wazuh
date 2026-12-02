#!/usr/bin/env python3
"""
anomaly_ids.py - Bộ A (v2): Anomaly-IDS (1 lớp) gộp trong MỘT file, nay có cả phần trích feature từ
dữ liệu IoT THÔ (PCAP, telemetry cảm biến) thành feature giống các bộ dữ liệu IoT công khai.

Bốn mô hình: iforest, autoencoder (không giám sát, chỉ cần baseline sạch);
             xgboost, lightgbm (có giám sát, nhị phân benign/attack, cần dữ liệu tấn công có nhãn).

PROFILE = nguồn dữ liệu + bộ feature (chọn bằng --profile; bundle ghi nhớ profile):
  suricata    event `flow` của Suricata (eve.json / syslog), 43 feature  [mặc định, như Bộ A cũ]
  ciciot2023  PCAP -> cửa sổ N gói (mặc định 10) trên mỗi luồng 2 chiều, 46 feature đặt tên như CICIoT2023
              (Header_Length, Protocol Type, Rate, Srate, ..., Magnitue, Radius, Covariance, Variance, Weight)
  nbaiot      PCAP -> 115 feature theo từng gói kiểu N-BaIoT / Kitsune AfterImage (thống kê suy giảm theo thời
              gian, 5 hằng số λ: MI_dir_L5_weight, HH_L0.1_pcc, HpHp_L1_radius, ...)
  iotwin      PCAP -> cửa sổ THỜI GIAN theo từng thiết bị (IP nguồn), 35 feature w_* (kiểu DataSense: đếm gói,
              cổng/IP đích khác nhau, cờ TCP, kích thước, giao thức IoT như MQTT/CoAP)
  telemetry   log cảm biến (CSV/JSON lines: ts, device, value) -> cửa sổ thời gian theo thiết bị, 15 feature t_*

LƯU Ý QUAN TRỌNG: các hàm trích feature IoT là cài đặt LẠI theo mô tả công khai của dataset, KHÔNG phải công cụ gốc
của tác giả dataset, nên tên cột giống nhưng giá trị chỉ gần đúng (nbaiot: hiệp phương sai dùng ước lượng đơn giản
thay cho bộ ngoại suy của Kitsune; ciciot2023: cách lấy cờ/giao thức theo gói cuối cửa sổ). Dùng để (1) chạy phát hiện
trên traffic IoT thật của bạn và (2) tự tạo CSV có tên cột tương thích Bộ C, KHÔNG dùng để so sánh số liệu trực tiếp
với bảng điểm trong bài của dataset gốc. PCAP chỉ áp dụng cho traffic IP (Wi-Fi/Ethernet, MQTT/CoAP, đường
gateway LoRaWAN <-> network server), không phải khung vô tuyến LoRa.

Lệnh:
  extract    dữ liệu thô -> CSV feature kiểu dataset IoT (tuỳ chọn gán nhãn theo attack_windows.csv)
  collect    dữ liệu thô -> baseline.npz (feature đã chuẩn bị cho train)
  train      train một hoặc tất cả mô hình -> models/anomaly_<tên>.pkl
  evaluate   so sánh các bundle trên một đợt tấn công thử
  run        chạy thời gian thực: 1 model active + các model shadow, đổi nóng qua file điều khiển

attack_windows.csv (mọi nhãn khác 'benign' đều là tấn công; attacker_ip = IP nguồn, hoặc tên thiết bị với telemetry):
    label,attacker_ip,start,end
    attack,192.168.10.50,2026-10-24T10:00:00+07:00,2026-10-24T10:02:10+07:00

Ví dụ:
  # Suricata (như Bộ A cũ)
  python anomaly_ids.py collect --input '/var/log/suricata/*/eve.json' --follow --hours 48 --out baseline.npz
  python anomaly_ids.py train --model iforest
  python anomaly_ids.py run --model iforest --shadow autoencoder --syslog-port 5514 --allowed-ip 192.168.1.1

  # PCAP của thiết bị IoT: xuất CSV kiểu CICIoT2023 (tương thích Bộ C), có nhãn theo cửa sổ tấn công
  python anomaly_ids.py extract --profile ciciot2023 --input iot_benign.pcap --out benign.csv --label BenignTraffic
  python anomaly_ids.py extract --profile ciciot2023 --input run1.pcap --windows w1.csv --out run1.csv
  # N-BaIoT: không có cột nhãn, nhãn nằm ở tên file
  python anomaly_ids.py extract --profile nbaiot --input mirai_syn.pcap --out 1.mirai.syn.csv

  # PCAP -> baseline -> train -> chạy
  python anomaly_ids.py collect --profile ciciot2023 --input benign_week.pcap --out baseline_iot.npz
  python anomaly_ids.py train --data baseline_iot.npz --model iforest
  python anomaly_ids.py train --data baseline_iot.npz --model lightgbm --run run1.pcap w1.csv
  python anomaly_ids.py evaluate --models iforest lightgbm --input run3.pcap --windows w3.csv
  python anomaly_ids.py run --model iforest --pcap capture.pcap                # phát lại file rồi thoát
  tcpdump -i eth0 -U -w - | python anomaly_ids.py run --model iforest --pcap -  # trực tiếp từ giao diện mạng

  # Telemetry cảm biến
  python anomaly_ids.py collect --profile telemetry --input sensors_clean.csv --out baseline_tel.npz

Đổi model từ Wazuh dùng script riêng `ids-model` (chỉ thư viện chuẩn, chạy bằng root trên agent).
Thư viện: numpy, scikit-learn; dpkt (PCAP); xgboost / lightgbm (nạp khi cần).
"""
import argparse
import csv
import glob
import gzip
import json
import logging
import math
import os
import pickle
import queue
import re
import signal
import socket
import socketserver
import sys
import threading
import time
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from functools import partial
from pathlib import Path

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score, roc_curve
from sklearn.preprocessing import StandardScaler
from sklearn.utils.class_weight import compute_sample_weight

log = logging.getLogger("anomaly_ids")


def iso_ts(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat()


# ======================================================================
# 1. TRÍCH FEATURE TỪ EVENT `flow` CỦA SURICATA (profile suricata)
# ======================================================================
TCP_FIN, TCP_SYN, TCP_RST, TCP_PSH, TCP_ACK = 0x01, 0x02, 0x04, 0x08, 0x10

FEATURES = [
    "flow_duration", "tot_fwd_pkts", "tot_bwd_pkts", "totlen_fwd_pkts", "totlen_bwd_pkts",
    "fwd_pkt_len_mean", "bwd_pkt_len_mean", "pkt_size_avg",
    "flow_byts_s", "flow_pkts_s", "fwd_pkts_s", "bwd_pkts_s",
    "down_up_ratio", "pkts_down_up_ratio",
    "is_tcp", "is_udp", "is_icmp", "dst_port_class", "src_port_ephemeral",
    "syn_flag", "fin_flag", "rst_flag", "psh_flag", "ack_flag",
    "fwd_psh_flag", "bwd_psh_flag", "half_open", "rejected",
    "ended_timeout",
    "has_app_proto", "is_http", "is_tls", "is_dns", "is_ssh",
    "same_dst_count", "same_srv_count", "same_srv_rate", "diff_srv_rate",
    "serror_rate", "rerror_rate",
    "src_unique_dports", "src_unique_dsts", "src_flow_count",
]
LOG_COLS = [   # cột đuôi dài -> log1p
    "flow_duration", "tot_fwd_pkts", "tot_bwd_pkts", "totlen_fwd_pkts", "totlen_bwd_pkts",
    "fwd_pkt_len_mean", "bwd_pkt_len_mean", "pkt_size_avg",
    "flow_byts_s", "flow_pkts_s", "fwd_pkts_s", "bwd_pkts_s",
    "down_up_ratio", "pkts_down_up_ratio",
    "same_dst_count", "same_srv_count", "src_unique_dports", "src_unique_dsts", "src_flow_count",
]
_TZ_FIX = re.compile(r"([+-]\d{2})(\d{2})$")


def parse_ts(s):
    """Suricata: 2024-01-25T10:30:45.123456+0000 (offset không có ':')."""
    if not s:
        return time.time()
    try:
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        pass
    try:
        return datetime.fromisoformat(_TZ_FIX.sub(r"\1:\2", s.replace("Z", "+00:00"))).timestamp()
    except ValueError:
        return time.time()


def _hex(v):
    try:
        return int(v, 16)
    except (TypeError, ValueError):
        return 0


def _dec(counter, key):
    c = counter[key] - 1
    if c <= 0:
        del counter[key]
    else:
        counter[key] = c


class SuricataFlowExtractor:
    """1 event `flow` = 1 mẫu 43 feature (TCP/UDP/ICMP) + cửa sổ trượt kiểu NSL-KDD và feature scan."""

    def __init__(self, time_window=5.0, max_window=50000, min_duration=0.001):
        self.time_window, self.max_window, self.min_duration = time_window, max_window, min_duration
        self._clock = 0.0
        self._win = deque()
        self._c_dst, self._c_dst_port = Counter(), Counter()
        self._c_dst_half, self._c_dst_rej, self._c_src = Counter(), Counter(), Counter()
        self._src_ports, self._src_hosts = defaultdict(Counter), defaultdict(Counter)

    def _add(self, e):
        _, src, dst, dport, half, rej = e
        self._win.append(e)
        self._c_dst[dst] += 1
        self._c_dst_port[(dst, dport)] += 1
        self._c_src[src] += 1
        self._src_ports[src][dport] += 1
        self._src_hosts[src][dst] += 1
        if half:
            self._c_dst_half[dst] += 1
        if rej:
            self._c_dst_rej[dst] += 1

    def _remove(self, e):
        _, src, dst, dport, half, rej = e
        _dec(self._c_dst, dst)
        _dec(self._c_dst_port, (dst, dport))
        _dec(self._c_src, src)
        _dec(self._src_ports[src], dport)
        _dec(self._src_hosts[src], dst)
        if not self._src_ports[src]:
            del self._src_ports[src]
        if not self._src_hosts[src]:
            del self._src_hosts[src]
        if half:
            _dec(self._c_dst_half, dst)
        if rej:
            _dec(self._c_dst_rej, dst)

    def _evict(self, now):
        limit = now - self.time_window
        while self._win and (self._win[0][0] < limit or len(self._win) > self.max_window):
            self._remove(self._win.popleft())

    def process_event(self, event):
        if event.get("event_type") != "flow":
            return None
        fl, tcp = event.get("flow") or {}, event.get("tcp") or {}
        proto = str(event.get("proto", "")).upper()
        is_tcp, is_udp = proto == "TCP", proto == "UDP"
        is_icmp = proto.startswith("ICMP") or proto == "IPV6-ICMP"

        pk_s, pk_c = fl.get("pkts_toserver", 0), fl.get("pkts_toclient", 0)
        by_s, by_c = fl.get("bytes_toserver", 0), fl.get("bytes_toclient", 0)
        if pk_s + pk_c == 0:
            return None

        ts_iso = event.get("timestamp", "")
        ts = max(parse_ts(ts_iso), self._clock)          # đồng hồ đơn điệu
        self._clock = ts

        dur = fl.get("age")
        if dur is None:
            dur = (max(parse_ts(fl.get("end")) - parse_ts(fl.get("start")), 0.0)
                   if fl.get("start") and fl.get("end") else 0.0)
        d = max(float(dur), self.min_duration)

        src, dst = event.get("src_ip", ""), event.get("dest_ip", "")
        sport, dport = event.get("src_port", 0) or 0, event.get("dest_port", 0) or 0
        f_ts, f_tc = _hex(tcp.get("tcp_flags_ts")), _hex(tcp.get("tcp_flags_tc"))
        syn = int(bool(tcp.get("syn")))
        half_open = int(is_tcp and syn and pk_c == 0)                  # SYN không được trả lời
        rejected = int(is_tcp and bool(f_tc & TCP_RST) and pk_c <= 1)  # server RST ngay
        app = (event.get("app_proto") or "").lower()

        self._evict(ts)
        self._add((ts, src, dst, dport, half_open, rejected))
        cnt, srv = self._c_dst[dst], self._c_dst_port[(dst, dport)]

        f = {
            "flow_duration": d * 1_000_000, "tot_fwd_pkts": pk_s, "tot_bwd_pkts": pk_c,
            "totlen_fwd_pkts": by_s, "totlen_bwd_pkts": by_c,
            "fwd_pkt_len_mean": by_s / pk_s if pk_s else 0.0,
            "bwd_pkt_len_mean": by_c / pk_c if pk_c else 0.0,
            "pkt_size_avg": (by_s + by_c) / (pk_s + pk_c),
            "flow_byts_s": (by_s + by_c) / d, "flow_pkts_s": (pk_s + pk_c) / d,
            "fwd_pkts_s": pk_s / d, "bwd_pkts_s": pk_c / d,
            "down_up_ratio": by_c / by_s if by_s else 0.0,
            "pkts_down_up_ratio": pk_c / pk_s if pk_s else 0.0,
            "is_tcp": int(is_tcp), "is_udp": int(is_udp), "is_icmp": int(is_icmp),
            "dst_port_class": 0 if dport < 1024 else (1 if dport < 49152 else 2),
            "src_port_ephemeral": int(sport >= 32768),
            "syn_flag": syn, "fin_flag": int(bool(tcp.get("fin"))), "rst_flag": int(bool(tcp.get("rst"))),
            "psh_flag": int(bool(tcp.get("psh"))), "ack_flag": int(bool(tcp.get("ack"))),
            "fwd_psh_flag": int(bool(f_ts & TCP_PSH)), "bwd_psh_flag": int(bool(f_tc & TCP_PSH)),
            "half_open": half_open, "rejected": rejected,
            "ended_timeout": int(fl.get("reason") == "timeout"),
            "has_app_proto": int(app not in ("", "unknown", "failed")),
            "is_http": int(app in ("http", "http2")), "is_tls": int(app == "tls"),
            "is_dns": int(app == "dns"), "is_ssh": int(app == "ssh"),
            "same_dst_count": cnt, "same_srv_count": srv,
            "same_srv_rate": srv / cnt, "diff_srv_rate": 1.0 - srv / cnt,
            "serror_rate": self._c_dst_half[dst] / cnt, "rerror_rate": self._c_dst_rej[dst] / cnt,
            "src_unique_dports": len(self._src_ports[src]), "src_unique_dsts": len(self._src_hosts[src]),
            "src_flow_count": self._c_src[src],
        }
        f.update({"src_ip": src, "dst_ip": dst, "src_port": sport, "dst_port": dport, "protocol": proto,
                  "timestamp": ts_iso, "suricata_alerted": bool(fl.get("alerted"))})
        return f

    def flush(self):
        return []


# ======================================================================
# 2. NGUỒN DỮ LIỆU SURICATA: TAIL NHIỀU eve.json + NHẬN SYSLOG
# ======================================================================
DEFAULT_PATTERNS = ["/var/log/suricata/eve.json",        # OPNsense (thường), Linux
                    "/var/log/suricata/*/eve.json"]      # pfSense: suricata_<if><uuid>/eve.json


def sensor_name(path):
    parent = os.path.basename(os.path.dirname(os.path.abspath(path)))
    return "default" if parent == "suricata" else parent


class FileTail:
    def __init__(self, path, from_start):
        self.path, self.source = path, sensor_name(path)
        self.fh = open(path, "r", encoding="utf-8", errors="replace")
        self.inode = os.fstat(self.fh.fileno()).st_ino
        self.partial = ""
        if not from_start:
            self.fh.seek(0, 2)

    def read_lines(self, max_lines=5000):
        out = []
        for _ in range(max_lines):
            line = self.fh.readline()
            if not line:
                break
            if not line.endswith("\n"):                  # dòng ghi dở
                self.partial += line
                break
            out.append(self.partial + line)
            self.partial = ""
        return out

    def rotated(self):
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return True
        return st.st_ino != self.inode or st.st_size < self.fh.tell()

    def close(self):
        try:
            self.fh.close()
        except Exception:
            pass


class MultiEveTailer(threading.Thread):
    """Tự phát hiện eve.json mới (kể cả mỗi interface một thư mục), xử lý rotation."""

    def __init__(self, out_q, patterns=None, rescan_interval=10):
        super().__init__(daemon=True, name="MultiEveTailer")
        self.out_q, self.patterns = out_q, patterns or DEFAULT_PATTERNS
        self.rescan_interval = rescan_interval
        self.tails, self.first_scan, self.running, self.dropped = {}, True, True, 0

    def _scan(self):
        found = set()
        for p in self.patterns:
            found.update(glob.glob(p))
        for path in found:
            if path in self.tails:
                continue
            try:
                self.tails[path] = FileTail(path, from_start=not self.first_scan)
                log.info("Tail: %s (sensor=%s)", path, self.tails[path].source)
            except OSError as e:
                log.warning("Không mở được %s: %s", path, e)
        self.first_scan = False

    def _emit(self, source, line):
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            return
        try:
            self.out_q.put_nowait((source, event))
        except queue.Full:
            self.dropped += 1

    def run(self):
        last_scan = 0.0
        while self.running:
            now = time.time()
            if now - last_scan > self.rescan_interval:
                self._scan()
                last_scan = now
            got = False
            for path, t in list(self.tails.items()):
                if t.rotated():
                    for line in t.read_lines():
                        self._emit(t.source, line)
                    t.close()
                    del self.tails[path]
                    last_scan = 0.0
                    continue
                for line in t.read_lines():
                    got = True
                    self._emit(t.source, line)
            if not got:
                time.sleep(0.1)

    def stop(self):
        self.running = False


def extract_json(raw):
    i = raw.find("{")
    if i < 0:
        return None
    try:
        return json.loads(raw[i:])
    except json.JSONDecodeError:
        return None


class _UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        for line in self.request[0].decode("utf-8", "replace").splitlines():
            self.server.sink(self.client_address[0], line)


class _TCPHandler(socketserver.StreamRequestHandler):
    def handle(self):
        for raw in self.rfile:                           # mỗi message 1 dòng (\n)
            self.server.sink(self.client_address[0], raw.decode("utf-8", "replace"))


class _ThreadedUDP(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True


class _ThreadedTCP(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class SyslogReceiver:
    def __init__(self, out_q, host="0.0.0.0", port=5514, allowed_ips=None, use_tcp=True, use_udp=True):
        self.out_q, self.allowed_ips = out_q, set(allowed_ips or [])
        self.stats = {"accepted": 0, "rejected_ip": 0, "bad_json": 0, "dropped": 0}
        self.servers = []
        if use_udp:
            self.servers.append(_ThreadedUDP((host, port), _UDPHandler))
        if use_tcp:
            self.servers.append(_ThreadedTCP((host, port), _TCPHandler))
        for s in self.servers:
            s.sink = self._sink

    def _sink(self, peer_ip, line):
        if self.allowed_ips and peer_ip not in self.allowed_ips:
            self.stats["rejected_ip"] += 1
            return
        event = extract_json(line)
        if event is None:
            self.stats["bad_json"] += 1                  # thường do syslog cắt ngắn message
            return
        try:
            self.out_q.put_nowait((peer_ip, event))      # sensor = IP firewall
            self.stats["accepted"] += 1
        except queue.Full:
            self.stats["dropped"] += 1

    def start(self):
        for s in self.servers:
            threading.Thread(target=s.serve_forever, daemon=True).start()
        log.info("Syslog receiver sẵn sàng (%d listener)", len(self.servers))

    def stop(self):
        for s in self.servers:
            s.shutdown()


# ======================================================================
# 3. DỮ LIỆU IoT THÔ: ĐỌC PCAP VÀ TELEMETRY
# ======================================================================
_D = None


def _dpkt():
    global _D
    if _D is None:
        try:
            import dpkt
        except ImportError:
            sys.exit("Cần cài dpkt để đọc PCAP: pip install dpkt")
        _D = dpkt
    return _D


def open_pcap(path):
    D = _dpkt()
    f = sys.stdin.buffer if path == "-" else open(path, "rb")
    try:
        return f, D.pcap.Reader(f)
    except (ValueError, D.NeedData):
        if path == "-":
            raise
        f.seek(0)
        try:
            from dpkt import pcapng
        except ImportError:
            sys.exit("dpkt quá cũ để đọc pcapng; nâng cấp: pip install -U dpkt")
        return f, pcapng.Reader(f)


def parse_packet(ts, buf, link):
    """Gói -> dict: ts, len, MAC, ethertype, IP, giao thức, cổng, TTL, độ dài header, cờ TCP (bit), cửa sổ TCP,
    độ dài payload, phân mảnh, ARP, LLC. Gói lỗi/cụt vẫn được giữ lại với độ dài."""
    D = _dpkt()
    p = {"ts": float(ts), "len": len(buf), "src_mac": "", "dst_mac": "", "eth": 0, "ipv": 0, "src_ip": "",
         "dst_ip": "", "proto": 0, "sport": 0, "dport": 0, "ttl": 0, "hlen": 0, "flags": 0, "win": 0,
         "plen": 0, "frag": 0, "arp": 0, "llc": 0}
    try:
        if link == 1:                                    # Ethernet
            eth = D.ethernet.Ethernet(buf)
            p["src_mac"], p["dst_mac"], p["eth"] = eth.src.hex(), eth.dst.hex(), eth.type
            if eth.type <= 1500:                         # khung 802.3 (LLC)
                p["llc"] = 1
                return p
            l3 = eth.data
        elif link == 113:                                # Linux cooked capture
            sll = D.sll.SLL(buf)
            p["eth"] = sll.type
            l3 = sll.data
        elif link in (12, 14, 101):                      # raw IP
            l3 = D.ip6.IP6(buf) if (buf[0] >> 4) == 6 else D.ip.IP(buf)
        else:
            return p
        if isinstance(l3, D.arp.ARP):
            p["arp"] = 1
            if len(l3.spa) == 4:
                p["src_ip"], p["dst_ip"] = socket.inet_ntoa(l3.spa), socket.inet_ntoa(l3.tpa)
            return p
        if isinstance(l3, D.ip.IP):
            p["ipv"], p["src_ip"], p["dst_ip"] = 4, socket.inet_ntoa(l3.src), socket.inet_ntoa(l3.dst)
            p["proto"], p["ttl"], ip_h = l3.p, l3.ttl, l3.hl * 4
            p["frag"] = int(bool(l3.off & (D.ip.IP_MF | D.ip.IP_OFFMASK)))
            l4 = l3.data
        elif isinstance(l3, D.ip6.IP6):
            p["ipv"] = 6
            p["src_ip"] = socket.inet_ntop(socket.AF_INET6, l3.src)
            p["dst_ip"] = socket.inet_ntop(socket.AF_INET6, l3.dst)
            p["proto"], p["ttl"], ip_h = l3.nxt, l3.hlim, 40
            l4 = l3.data
        else:
            return p
        if isinstance(l4, D.tcp.TCP):
            p["sport"], p["dport"], p["flags"], p["win"] = l4.sport, l4.dport, l4.flags & 0xFF, l4.win
            p["hlen"], p["plen"] = ip_h + l4.off * 4, len(l4.data)
        elif isinstance(l4, D.udp.UDP):
            p["sport"], p["dport"] = l4.sport, l4.dport
            p["hlen"], p["plen"] = ip_h + 8, len(l4.data)
        else:
            p["hlen"] = ip_h
    except Exception:
        pass
    return p


def expand_files(paths):
    if isinstance(paths, str):
        paths = [paths]
    if paths == ["-"]:
        return ["-"]
    files = sorted({p for pat in paths for p in glob.glob(pat)}, key=os.path.getmtime)
    if not files:
        sys.exit("Không có file nào khớp: %s" % paths)
    return files


def iter_pcap(paths):
    for path in expand_files(paths):
        f, rd = open_pcap(path)
        link = rd.datalink()
        try:
            for ts, buf in rd:
                yield "pcap", parse_packet(ts, buf, link)
        finally:
            if path != "-":
                f.close()


def _to_epoch(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return parse_ts(str(v))


def iter_telemetry(paths, o):
    """Log cảm biến: JSON lines ({"ts":..,"device":..,"value":..}) hoặc CSV có dòng tiêu đề."""
    for path in expand_files(paths):
        f = sys.stdin if path == "-" else open(path, "r", encoding="utf-8", errors="replace")
        header = None
        try:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    if line[0] == "{":
                        d = json.loads(line)
                    else:
                        parts = next(csv.reader([line]))
                        if header is None:
                            header = parts
                            continue
                        d = dict(zip(header, parts))
                    yield "telemetry", {"ts": _to_epoch(d[o.ts_col]), "device": str(d[o.device_col]),
                                        "value": float(d[o.value_col])}
                except (KeyError, ValueError, TypeError):
                    continue
        finally:
            if path != "-":
                f.close()


class IterTailer(threading.Thread):
    """Đẩy các phần tử của một iterator (PCAP/telemetry) vào hàng đợi; báo `done` khi hết dữ liệu."""

    def __init__(self, out_q, iterator, done):
        super().__init__(daemon=True, name="IterTailer")
        self.out_q, self.iterator, self.done, self.running = out_q, iterator, done, True

    def run(self):
        try:
            for item in self.iterator:
                while self.running:
                    try:
                        self.out_q.put(item, timeout=1)
                        break
                    except queue.Full:
                        continue
                if not self.running:
                    break
        except Exception:
            log.exception("Lỗi khi đọc nguồn dữ liệu")
        finally:
            self.done.set()

    def stop(self):
        self.running = False


# ======================================================================
# 4. TRÍCH FEATURE IoT: CỬA SỔ (ciciot2023, iotwin, telemetry) VÀ AfterImage (nbaiot)
# ======================================================================
class WindowExtractor:
    """Gom sự kiện theo khoá thành cửa sổ (theo SỐ sự kiện hoặc theo THỜI GIAN) rồi tóm tắt thành 1 dòng feature.
    Cửa sổ ít sự kiện lâu không có dữ liệu mới được xả khi tới hạn idle (tính theo thời gian của dữ liệu)."""

    def __init__(self, key_fn, summarize, mode="count", size=10, min_events=2, idle=60.0, max_events=20000):
        self.key_fn, self.summarize, self.mode, self.size = key_fn, summarize, mode, size
        self.min_events, self.idle, self.max_events = min_events, idle, max_events
        self.buf, self.last, self.n = {}, {}, 0

    def process_event(self, ev):
        k, t, out = self.key_fn(ev), ev["ts"], []
        b = self.buf.get(k)
        if self.mode == "time" and b and t - b[0]["ts"] >= self.size:
            out.append(self.summarize(b))
            b = None
        if b is None:
            b = self.buf[k] = []
        if len(b) < self.max_events:
            b.append(ev)
        self.last[k] = t
        if self.mode == "count" and len(b) >= self.size:
            out.append(self.summarize(b))
            del self.buf[k]
            del self.last[k]
        self.n += 1
        if self.n % 2000 == 0:
            out += self._expire(t)
        return out

    def _expire(self, now):
        out = []
        for k in [k for k, t in self.last.items() if now - t > self.idle]:
            b = self.buf.pop(k, None)
            self.last.pop(k, None)
            if b and len(b) >= self.min_events:
                out.append(self.summarize(b))
        return out

    def flush(self):
        out = [self.summarize(b) for b in self.buf.values() if len(b) >= self.min_events]
        self.buf.clear()
        self.last.clear()
        return out


PROTO_NAME = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMP6", 2: "IGMP"}


def proto_name(p):
    return "ARP" if p["arp"] else PROTO_NAME.get(p["proto"], "OTHER")


def flow_key(p):
    """Khoá luồng 2 chiều (hai đầu mút sắp thứ tự + giao thức)."""
    a = (p["src_ip"] or p["src_mac"], p["sport"])
    b = (p["dst_ip"] or p["dst_mac"], p["dport"])
    return (min(a, b), max(a, b), p["proto"] if p["ipv"] else ("arp" if p["arp"] else p["eth"]))


def src_key(p):
    return p["src_ip"] or p["src_mac"] or "?"


def dev_key(e):
    return e["device"]


# --- profile ciciot2023: 46 feature trên cửa sổ N gói của một luồng -----------------------------
CICIOT_FEATURES = [
    "flow_duration", "Header_Length", "Protocol Type", "Duration", "Rate", "Srate", "Drate",
    "fin_flag_number", "syn_flag_number", "rst_flag_number", "psh_flag_number", "ack_flag_number",
    "ece_flag_number", "cwr_flag_number", "ack_count", "syn_count", "fin_count", "urg_count", "rst_count",
    "HTTP", "HTTPS", "DNS", "Telnet", "SMTP", "SSH", "IRC", "TCP", "UDP", "DHCP", "ARP", "ICMP", "IPv", "LLC",
    "Tot sum", "Min", "Max", "AVG", "Std", "Tot size", "IAT", "Number", "Magnitue", "Radius", "Covariance",
    "Variance", "Weight",
]
CICIOT_NOLOG = {"Protocol Type", "fin_flag_number", "syn_flag_number", "rst_flag_number", "psh_flag_number",
                "ack_flag_number", "ece_flag_number", "cwr_flag_number", "HTTP", "HTTPS", "DNS", "Telnet",
                "SMTP", "SSH", "IRC", "TCP", "UDP", "DHCP", "ARP", "ICMP", "IPv", "LLC"}
_FLAGBIT = {"fin": 1, "syn": 2, "rst": 4, "psh": 8, "ack": 16, "urg": 32, "ece": 64, "cwr": 128}
APP_PORTS = {"HTTP": {80, 8080}, "HTTPS": {443, 8443}, "DNS": {53}, "Telnet": {23}, "SMTP": {25, 587},
             "SSH": {22}, "IRC": {6667}, "DHCP": {67, 68}}


def ciciot_summary(pk):
    n, first, last = len(pk), pk[0], pk[-1]
    ts = np.array([p["ts"] for p in pk])
    sz = np.array([p["len"] for p in pk], dtype=float)
    init = first["src_ip"] or first["src_mac"]
    out = np.array([(p["src_ip"] or p["src_mac"]) == init for p in pk])
    dur = max(ts[-1] - ts[0], 0.001)
    s_out, s_in = sz[out], sz[~out]
    mo, mi = (s_out.mean() if len(s_out) else 0.0), (s_in.mean() if len(s_in) else 0.0)
    vo, vi = (s_out.var() if len(s_out) else 0.0), (s_in.var() if len(s_in) else 0.0)
    m = min(len(s_in), len(s_out))
    cov = float(np.cov(s_in[:m], s_out[:m])[0, 1]) if m >= 2 else 0.0
    fl = [p["flags"] for p in pk]
    cnt = lambda bit: sum(1 for x in fl if x & bit)
    lf = last["flags"]
    ports = {last["sport"], last["dport"]}
    row = {
        "flow_duration": float(ts[-1] - ts[0]), "Header_Length": float(np.mean([p["hlen"] for p in pk])),
        "Protocol Type": last["proto"], "Duration": float(np.mean([p["ttl"] for p in pk])),
        "Rate": n / dur, "Srate": len(s_out) / dur, "Drate": len(s_in) / dur,
        "ack_count": cnt(16), "syn_count": cnt(2), "fin_count": cnt(1), "urg_count": cnt(32), "rst_count": cnt(4),
        "TCP": int(last["proto"] == 6), "UDP": int(last["proto"] == 17), "ICMP": int(last["proto"] in (1, 58)),
        "ARP": last["arp"], "IPv": int(last["ipv"] > 0), "LLC": last["llc"],
        "Tot sum": float(sz.sum()), "Min": float(sz.min()), "Max": float(sz.max()), "AVG": float(sz.mean()),
        "Std": float(sz.std()), "Tot size": float(last["len"]),
        "IAT": float(np.diff(ts).mean()) if n > 1 else 0.0, "Number": n,
        "Magnitue": math.sqrt(mi + mo), "Radius": math.sqrt(vi + vo), "Covariance": cov,
        "Variance": float(vi / vo) if vo > 0 else 0.0, "Weight": float(len(s_in) * len(s_out)),
    }
    for name, bit in _FLAGBIT.items():
        if name in ("fin", "syn", "rst", "psh", "ack", "ece", "cwr"):
            row["%s_flag_number" % name] = int(bool(lf & bit))
    for name, ps in APP_PORTS.items():
        row[name] = int(bool(ports & ps))
    peer = first["dst_ip"] or first["dst_mac"]
    row.update({"src_ip": init, "dst_ip": peer, "src_port": first["sport"], "dst_port": first["dport"],
                "protocol": proto_name(first), "timestamp": iso_ts(ts[-1])})
    return row


# --- profile iotwin: cửa sổ THỜI GIAN theo thiết bị, 35 feature w_* ------------------------------
IOTWIN_FEATURES = [
    "w_pkts", "w_rate", "w_bytes", "w_size_avg", "w_size_std", "w_size_min", "w_size_max", "w_iat_avg",
    "w_iat_std", "w_uniq_dst_ips", "w_uniq_dst_ports", "w_uniq_src_ports", "w_tcp", "w_udp", "w_icmp", "w_arp",
    "w_syn", "w_ack", "w_fin", "w_rst", "w_psh", "w_urg", "w_win_avg", "w_frag", "w_ttl_avg", "w_ttl_min",
    "w_ttl_max", "w_bcast", "w_dns", "w_mqtt", "w_http", "w_tls", "w_coap", "w_payload_avg", "w_syn_ratio",
]


def _is_bcast(p):
    d = p["dst_ip"]
    return int(p["dst_mac"] == "ffffffffffff" or d.endswith(".255") or d == "255.255.255.255"
               or (p["ipv"] == 4 and d[:3].isdigit() and 224 <= int(d.split(".")[0]) <= 239))


def iotwin_summary(pk, win):
    n = len(pk)
    ts = np.array([p["ts"] for p in pk])
    sz = np.array([p["len"] for p in pk], dtype=float)
    iat = np.diff(ts) if n > 1 else np.zeros(1)
    fl = np.array([p["flags"] for p in pk])
    tcp = [p for p in pk if p["proto"] == 6]
    ttl = np.array([p["ttl"] for p in pk if p["ipv"]] or [0], dtype=float)
    has = lambda p, ps: p["sport"] in ps or p["dport"] in ps
    syn = int(((fl & 2) > 0).sum())
    first = pk[0]
    row = {
        "w_pkts": n, "w_rate": n / win, "w_bytes": float(sz.sum()), "w_size_avg": float(sz.mean()),
        "w_size_std": float(sz.std()), "w_size_min": float(sz.min()), "w_size_max": float(sz.max()),
        "w_iat_avg": float(iat.mean()), "w_iat_std": float(iat.std()),
        "w_uniq_dst_ips": len({p["dst_ip"] for p in pk if p["dst_ip"]}),
        "w_uniq_dst_ports": len({p["dport"] for p in pk if p["dport"]}),
        "w_uniq_src_ports": len({p["sport"] for p in pk if p["sport"]}),
        "w_tcp": len(tcp), "w_udp": sum(1 for p in pk if p["proto"] == 17),
        "w_icmp": sum(1 for p in pk if p["proto"] in (1, 58)), "w_arp": sum(p["arp"] for p in pk),
        "w_syn": syn, "w_ack": int(((fl & 16) > 0).sum()), "w_fin": int(((fl & 1) > 0).sum()),
        "w_rst": int(((fl & 4) > 0).sum()), "w_psh": int(((fl & 8) > 0).sum()), "w_urg": int(((fl & 32) > 0).sum()),
        "w_win_avg": float(np.mean([p["win"] for p in tcp])) if tcp else 0.0,
        "w_frag": sum(p["frag"] for p in pk), "w_ttl_avg": float(ttl.mean()), "w_ttl_min": float(ttl.min()),
        "w_ttl_max": float(ttl.max()), "w_bcast": sum(_is_bcast(p) for p in pk),
        "w_dns": sum(1 for p in pk if has(p, {53})), "w_mqtt": sum(1 for p in pk if has(p, {1883, 8883})),
        "w_http": sum(1 for p in pk if has(p, {80, 8080})), "w_tls": sum(1 for p in pk if has(p, {443, 8443})),
        "w_coap": sum(1 for p in pk if has(p, {5683, 5684})),
        "w_payload_avg": float(np.mean([p["plen"] for p in pk])), "w_syn_ratio": syn / n,
    }
    row.update({"src_ip": src_key(first), "dst_ip": first["dst_ip"], "src_port": first["sport"],
                "dst_port": first["dport"], "protocol": proto_name(first), "timestamp": iso_ts(ts[-1])})
    return row


# --- profile telemetry: cửa sổ thời gian theo thiết bị, 15 feature t_* ---------------------------
TEL_FEATURES = [
    "t_count", "t_rate", "t_mean", "t_std", "t_min", "t_max", "t_range", "t_median", "t_absdiff_mean",
    "t_absdiff_max", "t_gap_mean", "t_gap_max", "t_gap_std", "t_repeat_frac", "t_unique_frac",
]


def tel_summary(ev, win):
    v = np.array([e["value"] for e in ev])
    ts = np.array([e["ts"] for e in ev])
    n = len(v)
    d = np.abs(np.diff(v)) if n > 1 else np.zeros(1)
    g = np.diff(ts) if n > 1 else np.zeros(1)
    row = {
        "t_count": n, "t_rate": n / win, "t_mean": float(v.mean()), "t_std": float(v.std()),
        "t_min": float(v.min()), "t_max": float(v.max()), "t_range": float(v.max() - v.min()),
        "t_median": float(np.median(v)), "t_absdiff_mean": float(d.mean()), "t_absdiff_max": float(d.max()),
        "t_gap_mean": float(g.mean()), "t_gap_max": float(g.max()), "t_gap_std": float(g.std()),
        "t_repeat_frac": float((d == 0).mean()), "t_unique_frac": len(set(v.tolist())) / n,
    }
    row.update({"src_ip": ev[0]["device"], "dst_ip": "", "src_port": 0, "dst_port": 0, "protocol": "TELEMETRY",
                "timestamp": iso_ts(ts[-1])})
    return row


# --- profile nbaiot: 115 feature theo từng gói (thống kê suy giảm kiểu Kitsune AfterImage) -----------
LAMBDAS = (5, 3, 1, 0.1, 0.01)
LNAMES = ("L5", "L3", "L1", "L0.1", "L0.01")
_S1 = ("weight", "mean", "variance")
_S2 = ("weight", "mean", "std", "magnitude", "radius", "covariance", "pcc")
NB_STREAMS = (("MI_dir", _S1), ("H", _S1), ("HH", _S2), ("HH_jit", _S1), ("HpHp", _S2))
NBAIOT_FEATURES = ["%s_%s_%s" % (s, ln, st) for s, stats in NB_STREAMS for ln in LNAMES for st in stats]
_NB_NAMES = {(s, li): ["%s_%s_%s" % (s, LNAMES[li], st) for st in stats]
             for s, stats in NB_STREAMS for li in range(len(LNAMES))}


class _Inc:
    """Thống kê 1 chiều suy giảm theo thời gian: trọng số, trung bình, phương sai."""
    __slots__ = ("lam", "w", "ls", "ss", "t")

    def __init__(self, lam):
        self.lam, self.w, self.ls, self.ss, self.t = lam, 1e-20, 0.0, 0.0, None

    def decay(self, t):
        if self.t is None or t > self.t:
            if self.t is not None:
                f = 2.0 ** (-self.lam * (t - self.t))
                self.w *= f
                self.ls *= f
                self.ss *= f
            self.t = t

    def update(self, x, t):
        self.decay(t)
        self.w += 1.0
        self.ls += x
        self.ss += x * x

    def mean(self):
        return self.ls / self.w

    def var(self):
        m = self.ls / self.w
        return abs(self.ss / self.w - m * m)


class _Pair:
    """Hiệp phương sai suy giảm giữa 2 chiều (ước lượng đơn giản: dùng giá trị gần nhất của chiều kia)."""
    __slots__ = ("sr", "w", "t", "last")

    def __init__(self):
        self.sr, self.w, self.t, self.last = 0.0, 1e-20, None, [None, None]

    def update(self, d, x, t, m_self, m_other, lam):
        if self.t is not None and t > self.t:
            f = 2.0 ** (-lam * (t - self.t))
            self.sr *= f
            self.w *= f
        if self.t is None or t > self.t:
            self.t = t
        lo = self.last[1 - d]
        self.sr += (x - m_self) * ((lo - m_other) if lo is not None else 0.0)
        self.w += 1.0
        self.last[d] = x


class NBaIoTExtractor:
    """Mỗi gói -> 1 vector 115 feature: 5 luồng (MI_dir, H, HH, HH_jit, HpHp) x 5 hằng số λ."""

    def __init__(self, idle=300.0):
        self.s, self.pr, self.last_ts, self.n, self.idle = {}, {}, {}, 0, idle

    def _inc(self, stream, li, key, x, t):
        k = (stream, li, key)
        st = self.s.get(k)
        if st is None:
            st = self.s[k] = _Inc(LAMBDAS[li])
        st.update(x, t)
        return st

    def _one(self, stream, li, key, x, t, vals):
        st = self._inc(stream, li, key, x, t)
        vals.extend((st.w, st.mean(), st.var()))
        return st

    def _two(self, stream, li, key, rkey, x, t, vals):
        st = self._inc(stream, li, key, x, t)
        rv = self.s.get((stream, li, rkey))
        m1, v1 = st.mean(), st.var()
        if rv is not None:
            rv.decay(t)
            m2, v2 = rv.mean(), rv.var()
        else:
            m2 = v2 = 0.0
        lo, hi = (key, rkey) if key <= rkey else (rkey, key)
        pk = (stream, li, lo, hi)
        pr = self.pr.get(pk)
        if pr is None:
            pr = self.pr[pk] = _Pair()
        pr.update(0 if key == lo else 1, x, t, m1, m2, LAMBDAS[li])
        cov = pr.sr / pr.w
        s1, s2 = math.sqrt(v1), math.sqrt(v2)
        pcc = max(-1.0, min(1.0, cov / (s1 * s2))) if s1 * s2 > 1e-12 else 0.0
        vals.extend((st.w, m1, s1, math.sqrt(m1 * m1 + m2 * m2), math.sqrt(v1 + v2), cov, pcc))

    def process_event(self, p):
        src, dst = p["src_ip"] or p["src_mac"], p["dst_ip"] or p["dst_mac"]
        if not src:
            return None
        t, x = p["ts"], float(p["len"])
        k_mi, k_hh = (p["src_mac"], src), (src, dst)
        k_hp, rk_hp = (src, p["sport"], dst, p["dport"]), (dst, p["dport"], src, p["sport"])
        prev = self.last_ts.get(k_hh)
        jit = (t - prev) if prev is not None else 0.0
        self.last_ts[k_hh] = t
        f = {}
        for li in range(len(LAMBDAS)):
            v = []
            self._one("MI_dir", li, k_mi, x, t, v)
            f.update(zip(_NB_NAMES[("MI_dir", li)], v))
            v = []
            self._one("H", li, src, x, t, v)
            f.update(zip(_NB_NAMES[("H", li)], v))
            v = []
            self._two("HH", li, k_hh, (dst, src), x, t, v)
            f.update(zip(_NB_NAMES[("HH", li)], v))
            v = []
            self._one("HH_jit", li, k_hh, jit, t, v)
            f.update(zip(_NB_NAMES[("HH_jit", li)], v))
            v = []
            self._two("HpHp", li, k_hp, rk_hp, x, t, v)
            f.update(zip(_NB_NAMES[("HpHp", li)], v))
        f.update({"src_ip": src, "dst_ip": dst, "src_port": p["sport"], "dst_port": p["dport"],
                  "protocol": proto_name(p), "timestamp": iso_ts(t)})
        self.n += 1
        if self.n % 50000 == 0:
            self._cleanup(t)
        return f

    def _cleanup(self, now):
        for d in (self.s, self.pr):
            for k in [k for k, v in d.items() if v.t is not None and now - v.t > self.idle]:
                del d[k]
        for k in [k for k, t in self.last_ts.items() if now - t > self.idle]:
            del self.last_ts[k]

    def flush(self):
        return []


# ======================================================================
# 5. PROFILE: NGUỒN + BỘ FEATURE + CÁCH CHUẨN BỊ VECTOR
# ======================================================================
class Profile:
    def __init__(self, name, source, features, factory, log_cols=None):
        self.name, self.source, self.features, self.factory = name, source, list(features), factory
        lc = set(log_cols) if log_cols is not None else None
        self.log_idx = np.array([i for i, c in enumerate(self.features) if lc is None or c in lc], dtype=int)

    def make(self, o):
        return self.factory(o)

    def vector(self, feat):
        """Dict feature -> vector float32; signed-log1p cho cột đuôi dài."""
        v = np.array([feat.get(c, 0.0) for c in self.features], dtype=np.float64)
        if len(self.log_idx):
            x = v[self.log_idx]
            v[self.log_idx] = np.sign(x) * np.log1p(np.abs(x))
        return v.astype(np.float32)


def _win(o, default):
    return float(getattr(o, "window_seconds", None) or default)


PROFILES = {
    "suricata": Profile("suricata", "eve", FEATURES, lambda o: SuricataFlowExtractor(), LOG_COLS),
    "ciciot2023": Profile(
        "ciciot2023", "pcap", CICIOT_FEATURES,
        lambda o: WindowExtractor(flow_key, ciciot_summary, "count", int(o.window_packets),
                                  min_events=int(o.min_packets), idle=60.0),
        [c for c in CICIOT_FEATURES if c not in CICIOT_NOLOG]),
    "nbaiot": Profile("nbaiot", "pcap", NBAIOT_FEATURES, lambda o: NBaIoTExtractor(),
                      [c for c in NBAIOT_FEATURES if not c.endswith("_pcc")]),
    "iotwin": Profile(
        "iotwin", "pcap", IOTWIN_FEATURES,
        lambda o: WindowExtractor(src_key, partial(iotwin_summary, win=_win(o, 10.0)), "time", _win(o, 10.0),
                                  min_events=1, idle=120.0),
        [c for c in IOTWIN_FEATURES if c != "w_syn_ratio"]),
    "telemetry": Profile(
        "telemetry", "telemetry", TEL_FEATURES,
        lambda o: WindowExtractor(dev_key, partial(tel_summary, win=_win(o, 60.0)), "time", _win(o, 60.0),
                                  min_events=2, idle=300.0),
        None),
}

DEFAULT_OPTS = {"window_packets": 10, "min_packets": 3, "window_seconds": None,
                "ts_col": "ts", "device_col": "device", "value_col": "value"}


def opts_from_args(a):
    return {k: getattr(a, k, v) for k, v in DEFAULT_OPTS.items()}


def make_opts(d):
    return argparse.Namespace(**{**DEFAULT_OPTS, **(d or {})})


# ======================================================================
# 6. DỮ LIỆU: ĐỌC NGUỒN, TRÍCH FEATURE, GÁN NHÃN THEO attack_windows.csv
# ======================================================================
def iter_offline(patterns):
    for path in expand_files(patterns):
        opener = gzip.open if path.endswith(".gz") else open
        sensor = sensor_name(path)
        with opener(path, "rt", encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    yield sensor, json.loads(line)
                except json.JSONDecodeError:
                    continue


def iter_source(profile, patterns, o):
    if profile.source == "eve":
        return iter_offline(patterns)
    if profile.source == "pcap":
        return iter_pcap(patterns)
    return iter_telemetry(patterns, o)


def _as_list(x):
    return [] if x is None else ([x] if isinstance(x, dict) else x)


def iter_features(events, profile, o, drop_alerted=True, exclude_ips=frozenset()):
    """Mỗi sensor 1 extractor; xả nốt cửa sổ còn dở ở cuối. Lọc diễn ra SAU khi extractor đã cập nhật trạng thái."""
    extractors = {}
    for sensor, ev in events:
        ex = extractors.get(sensor)
        if ex is None:
            ex = extractors[sensor] = profile.make(o)
        for feat in _as_list(ex.process_event(ev)):
            if drop_alerted and feat.get("suricata_alerted"):
                continue
            if feat["src_ip"] in exclude_ips or feat["dst_ip"] in exclude_ips:
                continue
            yield profile.vector(feat), feat
    for ex in extractors.values():
        for feat in ex.flush():
            if feat["src_ip"] in exclude_ips or feat["dst_ip"] in exclude_ips:
                continue
            yield profile.vector(feat), feat


def meta_of(feat):
    return (parse_ts(feat["timestamp"]), feat["src_ip"], feat["dst_ip"], int(feat["dst_port"]), feat["protocol"])


def pack(vecs, metas, profile, opts):
    return {
        "X": np.vstack(vecs) if vecs else np.empty((0, len(profile.features)), np.float32),
        "ts": np.array([m[0] for m in metas], dtype=np.float64),
        "src": np.array([m[1] for m in metas], dtype="U64"),
        "dst": np.array([m[2] for m in metas], dtype="U64"),
        "dport": np.array([m[3] for m in metas], dtype=np.int32),
        "proto": np.array([m[4] for m in metas], dtype="U16"),
        "features": np.array(profile.features),
        "profile": np.array(profile.name),
        "opts": np.array(json.dumps(opts)),
    }


def load_windows(path, slack=120.0):
    def t(v):
        try:
            return float(v)
        except ValueError:
            return parse_ts(v)
    with open(path, newline="") as f:
        return [{"label": r["label"], "ip": r["attacker_ip"], "start": t(r["start"]), "end": t(r["end"]) + slack}
                for r in csv.DictReader(f)]


def load_labeled(patterns, windows_csv, profile, opts, slack=120.0, first_gid=0):
    """Trích feature của 1 đợt chạy và gán nhãn theo windows. Dòng ngoài mọi window = 'benign'."""
    o = make_opts(opts)
    vecs, metas = [], []
    for vec, feat in iter_features(iter_source(profile, patterns, o), profile, o, drop_alerted=False):
        vecs.append(vec)
        metas.append(meta_of(feat))
    d = pack(vecs, metas, profile, opts)
    n = len(d["X"])
    lab, gid, g = np.array(["benign"] * n, dtype=object), np.full(n, -1, dtype=int), first_gid
    for w in load_windows(windows_csv, slack):
        m = (d["src"] == w["ip"]) & (d["ts"] >= w["start"]) & (d["ts"] <= w["end"]) & (lab == "benign")
        lab[m], gid[m] = w["label"], g
        g += 1
    return d, lab, gid, g


def load_runs(runs, profile, opts, slack=120.0):
    Xs, labs, gids, g = [], [], [], 0
    for src, wcsv in runs:
        d, lab, gid, g = load_labeled([src], wcsv, profile, opts, slack, g)
        if len(d["X"]) == 0:
            print("CẢNH BÁO: %s không có dòng feature nào" % src)
            continue
        Xs.append(d["X"])
        labs.append(lab)
        gids.append(gid)
    if not Xs:
        sys.exit("Không đọc được dữ liệu tấn công nào.")
    return np.vstack(Xs), np.concatenate(labs), np.concatenate(gids)


def cmd_collect(a):
    profile, opts = PROFILES[a.profile], opts_from_args(a)
    o = make_opts(opts)
    tailer = None
    if a.follow:
        if profile.source != "eve":
            sys.exit("--follow chỉ dùng cho profile suricata. Với IoT: ghi PCAP rồi chạy collect, hoặc --input - (stdin).")
        q = queue.Queue(maxsize=200000)
        tailer = MultiEveTailer(q, a.input)
        tailer.start()
        deadline = time.time() + a.hours * 3600
        print("Thu live %.1f giờ (Ctrl+C để dừng sớm và vẫn lưu)" % a.hours)

        def gen():
            while time.time() < deadline:
                try:
                    yield q.get(timeout=1)
                except queue.Empty:
                    pass
        events = gen()
    else:
        events = iter_source(profile, a.input, o)

    vecs, metas = [], []
    try:
        for vec, feat in iter_features(events, profile, o, not a.keep_alerted, set(a.exclude_ip)):
            vecs.append(vec)
            metas.append(meta_of(feat))
            if len(vecs) % 100000 == 0:
                print("  %s dòng..." % format(len(vecs), ","))
    except KeyboardInterrupt:
        print("Dừng sớm, lưu phần đã thu.")
    finally:
        if tailer:
            tailer.stop()

    data = pack(vecs, metas, profile, opts)
    np.savez_compressed(a.out, **data)
    if len(vecs):
        span_h = (data["ts"].max() - data["ts"].min()) / 3600
        print("[%s] Đã lưu %s dòng vào %s (%.2f giờ dữ liệu)" % (profile.name, format(len(vecs), ","), a.out, span_h))
        if span_h < 24:
            print("CẢNH BÁO: baseline < 24 giờ. Nên >= 48 giờ (IoT: bao phủ đủ chu kỳ hoạt động của thiết bị).")
    else:
        print("Không thu được dòng nào (kiểm tra đường dẫn và định dạng dữ liệu).")


def _fmt(v):
    return str(v) if isinstance(v, (int, np.integer)) else "%.10g" % v


def cmd_extract(a):
    """Dữ liệu thô -> CSV feature kiểu dataset IoT (cột đặt theo profile), tuỳ chọn thêm cột nhãn `label`."""
    profile, opts = PROFILES[a.profile], opts_from_args(a)
    o = make_opts(opts)
    wins = load_windows(a.windows, a.slack) if a.windows else []
    labelled = profile.name != "nbaiot" and bool(wins or a.label)
    if profile.name == "nbaiot" and (wins or a.label):
        print("Lưu ý: N-BaIoT không có cột nhãn; hãy đặt tên file theo quy ước (vd 1.benign.csv, 1.mirai.syn.csv).")
    benign = a.benign_label or ("BenignTraffic" if profile.name == "ciciot2023" else "benign")
    header = list(profile.features) + (["ts", "src_ip", "dst_ip", "src_port", "dst_port"] if a.meta else []) \
        + (["label"] if labelled else [])
    n = 0
    with open(a.out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        for _, feat in iter_features(iter_source(profile, a.input, o), profile, o, drop_alerted=False):
            row = [_fmt(feat.get(c, 0)) for c in profile.features]
            ts = parse_ts(feat["timestamp"])
            if a.meta:
                row += ["%.6f" % ts, feat["src_ip"], feat["dst_ip"], feat["src_port"], feat["dst_port"]]
            if labelled:
                lab = a.label or benign
                for win in wins:
                    if win["ip"] == feat["src_ip"] and win["start"] <= ts <= win["end"]:
                        lab = win["label"]
                        break
                row.append(lab)
            w.writerow(row)
            n += 1
    print("[%s] Đã ghi %s dòng, %d cột feature -> %s" % (profile.name, format(n, ","), len(profile.features), a.out))
    if not labelled and profile.name != "nbaiot":
        print("Chưa có cột nhãn (dùng --label hoặc --windows) nên Bộ C chưa dùng trực tiếp được file này.")


# ======================================================================
# 7. KHUNG CHẠY THỜI GIAN THỰC (micro-batch, gom alert, ghi JSON lines)
# ======================================================================
class BasePipeline:
    """Lớp con cài: process_batch(X, metas), alert_fields(key, entry), (tuỳ chọn) keep(key, entry).
    key luôn bắt đầu bằng (srcip, sensor, ...).  metas[i] = (sensor, src, dst, dport, proto, ts_iso).
    Nguồn: eve.json/syslog (profile suricata) hoặc iterator PCAP/telemetry (iter_factory)."""
    integration = "base"

    def __init__(self, alerts_path, profile, opts, eve_patterns=None, syslog_port=None, allowed_ips=None,
                 iter_factory=None, batch_size=256, max_wait=0.5, agg_window=10.0, queue_size=100_000):
        self.alerts_path = alerts_path
        Path(alerts_path).parent.mkdir(parents=True, exist_ok=True)
        self.profile, self.opts = profile, make_opts(opts)
        self.q = queue.Queue(maxsize=queue_size)
        self.eve_patterns, self.syslog_port, self.allowed_ips = eve_patterns, syslog_port, allowed_ips
        self.iter_factory = iter_factory
        self.batch_size, self.max_wait, self.agg_window = batch_size, max_wait, agg_window
        self.extractors, self.agg = {}, {}
        self.tailer = self.syslog = self.consumer = self.source = None
        self.source_done = threading.Event()
        self.running = False
        self.stats = {"flows": 0, "alerts_written": 0}

    def process_batch(self, X, metas):
        raise NotImplementedError

    def alert_fields(self, key, e):
        raise NotImplementedError

    def keep(self, key, e):
        return True

    def aggregate(self, key, ts, dst, dport, proto):
        e = self.agg.get(key)
        if e is None:
            e = self.agg[key] = {"count": 0, "first": ts, "last": ts, "dsts": set(), "dports": set(),
                                 "proto": proto, "dst0": dst, "dport0": dport}
        e["count"] += 1
        e["last"] = ts
        if len(e["dsts"]) < 1000:                        # chặn bộ nhớ khi bị scan/flood lớn
            e["dsts"].add(dst)
        if len(e["dports"]) < 1000:
            e["dports"].add(dport)
        return e

    def emit(self):
        lines = []
        for key, e in self.agg.items():
            if not self.keep(key, e):
                continue
            a = {"timestamp": iso_now(), "integration": self.integration, "profile": self.profile.name,
                 "srcip": key[0], "sensor": key[1],
                 "dstip": e["dst0"], "dstport": e["dport0"], "protocol": e["proto"],
                 "flow_count": e["count"], "dst_count": len(e["dsts"]), "dst_port_count": len(e["dports"]),
                 "first_seen": e["first"], "last_seen": e["last"], "window_s": self.agg_window}
            a.update(self.alert_fields(key, e))
            lines.append(json.dumps(a))
        self.agg.clear()
        if lines:
            with open(self.alerts_path, "a") as f:       # mở lại mỗi lần: logrotate đổi tên file không mất alert
                f.write("\n".join(lines) + "\n")
            self.stats["alerts_written"] += len(lines)

    def _extractor(self, sensor):
        ex = self.extractors.get(sensor)
        if ex is None:
            ex = self.extractors[sensor] = self.profile.make(self.opts)
            log.info("Sensor mới: %s", sensor)
        return ex

    @staticmethod
    def _meta(sensor, feat):
        return (sensor, feat["src_ip"], feat["dst_ip"], feat["dst_port"], feat["protocol"], feat["timestamp"])

    def _safe_batch(self, vecs, metas):
        try:
            self.process_batch(np.vstack(vecs), metas)
            self.stats["flows"] += len(vecs)
        except Exception:
            log.exception("Lỗi khi xử lý batch")

    def _consume(self):
        vecs, metas, t_first, last_emit = [], [], None, time.time()
        while self.running:
            try:
                sensor, event = self.q.get(timeout=0.2)
                for feat in _as_list(self._extractor(sensor).process_event(event)):
                    vecs.append(self.profile.vector(feat))
                    metas.append(self._meta(sensor, feat))
                    if t_first is None:
                        t_first = time.time()
            except queue.Empty:
                pass
            now = time.time()
            if vecs and (len(vecs) >= self.batch_size or now - t_first >= self.max_wait):
                self._safe_batch(vecs, metas)
                vecs, metas, t_first = [], [], None
            if now - last_emit >= self.agg_window:
                self.emit()
                last_emit = now
        if vecs:
            self._safe_batch(vecs, metas)

    def _report(self):
        while self.running:
            time.sleep(60)
            log.info("STATS %s | hàng đợi=%d | sensor=%s", self.stats, self.q.qsize(), list(self.extractors))

    def start(self):
        self.running = True
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, lambda *_: setattr(self, "running", False))
        if self.iter_factory is not None:
            self.source = IterTailer(self.q, self.iter_factory(), self.source_done)
            self.source.start()
        else:
            if self.eve_patterns is not None:
                self.tailer = MultiEveTailer(self.q, self.eve_patterns)
                self.tailer.start()
            if self.syslog_port:
                self.syslog = SyslogReceiver(self.q, port=self.syslog_port, allowed_ips=self.allowed_ips)
                self.syslog.start()
        self.consumer = threading.Thread(target=self._consume)
        self.consumer.start()
        threading.Thread(target=self._report, daemon=True).start()
        log.info("%s [%s] đã chạy", self.integration, self.profile.name)
        while self.running:
            time.sleep(0.5)
            if self.iter_factory is not None and self.source_done.is_set() and self.q.empty():
                log.info("Nguồn dữ liệu đã hết, kết thúc")
                break
        self.stop()

    def stop(self):
        self.running = False
        if self.consumer:
            self.consumer.join(timeout=10)
        for t in (self.tailer, self.source):
            if t:
                t.stop()
        if self.syslog:
            self.syslog.stop()
        pending = [(s, f) for s, ex in self.extractors.items() for f in ex.flush()]
        if pending:                                      # xả nốt cửa sổ còn dở
            self._safe_batch([self.profile.vector(f) for _, f in pending], [self._meta(s, f) for s, f in pending])
        self.emit()
        log.info("%s đã dừng", self.integration)


def iso_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ======================================================================
# 8. CÁC BỘ PHÁT HIỆN: iforest, autoencoder, xgboost, lightgbm
# ======================================================================
CLIP = 10.0


def cap(A, k, rng):
    if k is None or len(A) <= k:
        return A
    return A[rng.choice(len(A), k, replace=False)]


class Detector:
    """Giao diện chung: fit(Xb, Xa, seed, names); score(X) (CAO = bất thường hơn); explain(x)."""
    name = "base"
    kind = "unsupervised"          # unsupervised | supervised
    needs_labels = False

    def _prep_fit(self, Xb, names):
        self.scaler = StandardScaler().fit(Xb)
        self.names = list(names) if names else ["f%d" % i for i in range(Xb.shape[1])]

    def _z(self, X):
        return np.clip(self.scaler.transform(X), -CLIP, CLIP)

    def fit(self, Xb, Xa=None, seed=42, names=None):
        raise NotImplementedError

    def score(self, X):
        raise NotImplementedError

    def explain(self, x, k=3):
        """3 feature lệch nhiều nhất so với baseline (z-score)."""
        z = self.scaler.transform(np.asarray(x).reshape(1, -1))[0]
        return ", ".join("%s(%+.1f)" % (self.names[j], z[j]) for j in np.argsort(-np.abs(z))[:k])


class IForestDetector(Detector):
    name = "iforest"

    def fit(self, Xb, Xa=None, seed=42, names=None):
        from sklearn.ensemble import IsolationForest
        self._prep_fit(Xb, names)
        self.model = IsolationForest(n_estimators=200, contamination="auto",
                                     random_state=seed, n_jobs=-1).fit(self._z(Xb))
        return self

    def score(self, X):
        return -self.model.score_samples(self._z(X))


class AutoencoderDetector(Detector):
    """Autoencoder nhỏ bằng sklearn MLPRegressor (không cần PyTorch); độ rộng theo số chiều."""
    name = "autoencoder"

    def fit(self, Xb, Xa=None, seed=42, names=None):
        from sklearn.neural_network import MLPRegressor
        rng = np.random.default_rng(seed)
        self._prep_fit(Xb, names)
        d = Xb.shape[1]
        hid = (max(16, d // 2), max(8, d // 4), max(4, d // 8), max(8, d // 4), max(16, d // 2))
        Z = self._z(cap(Xb, 300_000, rng))
        self.model = MLPRegressor(hidden_layer_sizes=hid, early_stopping=True, max_iter=300,
                                  random_state=seed).fit(Z, Z)
        return self

    def score(self, X):
        Z = self._z(X)
        return ((Z - self.model.predict(Z)) ** 2).mean(axis=1)


class _Boosted(Detector):
    """Bộ phát hiện nhị phân CÓ GIÁM SÁT (benign vs attack). Điểm = P(attack)."""
    kind = "supervised"
    needs_labels = True

    def _make(self, seed):
        raise NotImplementedError

    def fit(self, Xb, Xa=None, seed=42, names=None):
        if Xa is None or len(Xa) == 0:
            raise ValueError("%s cần dữ liệu tấn công có nhãn (--run DỮ_LIỆU WINDOWS)" % self.name)
        rng = np.random.default_rng(seed)
        self._prep_fit(Xb, names)
        Xb = cap(Xb, 400_000, rng)
        X = np.vstack([Xb, Xa])
        y = np.r_[np.zeros(len(Xb), dtype=int), np.ones(len(Xa), dtype=int)]
        self.model = self._make(seed).fit(X, y, sample_weight=compute_sample_weight("balanced", y))
        return self

    def score(self, X):
        return self.model.predict_proba(X)[:, 1]


class XGBDetector(_Boosted):
    name = "xgboost"

    def _make(self, seed):
        import xgboost as xgb
        return xgb.XGBClassifier(n_estimators=300, learning_rate=0.05, max_depth=6, subsample=0.8,
                                 colsample_bytree=0.8, tree_method="hist", random_state=seed, n_jobs=-1)


class LGBMDetector(_Boosted):
    name = "lightgbm"

    def _make(self, seed):
        import lightgbm as lgb
        return lgb.LGBMClassifier(n_estimators=300, learning_rate=0.05, num_leaves=31,
                                  min_child_samples=10, subsample=0.8, subsample_freq=1,
                                  colsample_bytree=0.8, random_state=seed, n_jobs=-1, verbose=-1)


DETECTORS = {"iforest": IForestDetector, "autoencoder": AutoencoderDetector,
             "xgboost": XGBDetector, "lightgbm": LGBMDetector}


def calibrate(det, Xho, fpr):
    """Ngưỡng trên benign holdout để FPR = fpr; ref = mức 'rất bất thường' (FPR/10)."""
    s = det.score(Xho)
    thr = float(np.quantile(s, 1 - fpr))
    ref = float(np.quantile(s, 1 - fpr / 10))
    if ref <= thr:
        ref = thr + max(abs(thr) * 0.1, 1e-3)
    return thr, ref


class _Unpickler(pickle.Unpickler):
    """Bundle tạo khi file chạy như __main__ hoặc import dưới tên anomaly_ids: ánh xạ về module hiện tại."""
    def find_class(self, module, name):
        if module in ("__main__", "anomaly_ids"):
            return globals()[name]
        return super().find_class(module, name)


def save_bundle(path, det, thr, ref, fpr, profile, opts, **meta):
    with open(path, "wb") as f:
        pickle.dump({"detector": det, "name": det.name, "kind": det.kind, "threshold": thr, "score_ref": ref,
                     "features": list(profile.features), "profile": profile.name, "opts": opts,
                     "target_fpr": fpr, "trained_at": datetime.now(timezone.utc).isoformat(), **meta}, f)


def load_bundle(path):
    with open(path, "rb") as f:
        b = _Unpickler(f).load()
    b.setdefault("profile", "suricata")                 # bundle cũ (trước khi có profile)
    b.setdefault("opts", {})
    p = PROFILES.get(b["profile"])
    if p is None or list(b["features"]) != p.features:
        raise ValueError("Bundle %s có bộ feature khác profile '%s' hiện tại. Train lại." % (path, b["profile"]))
    return b


# ======================================================================
# 9. HUẤN LUYỆN VÀ ĐÁNH GIÁ: train | evaluate
# ======================================================================
FPR_POINTS = (0.001, 0.005, 0.01)


def bundle_path(models_dir, name):
    return os.path.join(models_dir, "anomaly_%s.pkl" % name)


def cmd_train(a):
    rng = np.random.default_rng(a.seed)
    d = np.load(a.data, allow_pickle=False)
    pname = str(d["profile"]) if "profile" in d.files else "suricata"
    profile = PROFILES[pname]
    if [str(x) for x in d["features"]] != profile.features:
        sys.exit("baseline.npz có bộ feature khác profile '%s' hiện tại. Chạy lại collect." % pname)
    opts = json.loads(str(d["opts"])) if "opts" in d.files else {}
    print("Profile: %s (%d feature)" % (pname, len(profile.features)))

    X = d["X"][np.argsort(d["ts"])]
    cut = int(len(X) * (1 - a.holdout))                  # holdout = phần CUỐI theo thời gian
    Xtr, Xho = X[:cut], cap(X[cut:], a.max_holdout, rng)
    if len(Xtr) < 2000:
        print("CẢNH BÁO: chỉ có %d mẫu train, quá ít để tin ngưỡng." % len(Xtr))

    Xa = None
    if a.run:
        Xr, lab, _ = load_runs(a.run, profile, opts, a.slack)
        Xa = Xr[lab != "benign"]
        print("Dữ liệu tấn công có nhãn: %s dòng" % format(len(Xa), ","))

    names = list(DETECTORS) if a.model == "all" else [a.model]
    os.makedirs(a.models_dir, exist_ok=True)
    for name in names:
        det = DETECTORS[name]()
        if det.needs_labels and (Xa is None or len(Xa) == 0):
            print("[%s] BỎ QUA: cần --run DỮ_LIỆU WINDOWS" % name)
            continue
        print("[%s] train trên %s dòng benign ..." % (name, format(len(Xtr), ",")), flush=True)
        try:
            t0 = time.time()
            det.fit(Xtr, Xa, a.seed, profile.features)
            fit_s = time.time() - t0
            thr, ref = calibrate(det, Xho, a.target_fpr)
        except ImportError as e:
            print("  BỎ QUA %s: thiếu thư viện (%s)" % (name, e))
            continue
        path = bundle_path(a.models_dir, name)
        save_bundle(path, det, thr, ref, a.target_fpr, profile, opts, n_train=int(len(Xtr)), fit_s=fit_s)
        print("  xong %.1fs | ngưỡng=%.4g | FPR holdout=%.3f%% -> %s"
              % (fit_s, thr, 100 * float((det.score(Xho) > thr).mean()), path))


def cmd_evaluate(a):
    rng = np.random.default_rng(a.seed)
    bundles = {}
    for name in a.models:
        try:
            bundles[name] = load_bundle(bundle_path(a.models_dir, name))
        except Exception as e:
            print("[%s] BỎ QUA: %s" % (name, e))
    if not bundles:
        sys.exit("Không có model nào để đánh giá (đã train chưa?).")
    b0 = next(iter(bundles.values()))
    profile = PROFILES[b0["profile"]]
    d, lab, _, _ = load_labeled(a.input, a.windows, profile, b0["opts"], a.slack)
    y_all = (lab != "benign").astype(int)
    if y_all.sum() == 0 or y_all.sum() == len(y_all):
        sys.exit("Không gán được nhãn: kiểm tra attacker_ip (IP nguồn như dữ liệu thấy, hoặc tên thiết bị), múi giờ, --slack.")

    # CÙNG một tập con cho mọi model
    ia, ib = np.where(y_all == 1)[0], np.where(y_all == 0)[0]
    if len(ia) > a.max_attack:
        ia = rng.choice(ia, a.max_attack, replace=False)
    if len(ib) > a.max_benign:
        ib = rng.choice(ib, a.max_benign, replace=False)
    idx = np.concatenate([ib, ia])
    X, y, L = d["X"][idx], y_all[idx], lab[idx]
    print("[%s] Đánh giá trên %s dòng (tấn công %s, benign %s)" % (
        profile.name, format(len(y), ","), format(int(y.sum()), ","), format(int((y == 0).sum()), ",")))

    res = {}
    for name, b in bundles.items():
        if b["profile"] != profile.name:
            print("[%s] BỎ QUA: khác profile" % name)
            continue
        t0 = time.perf_counter()
        s = b["detector"].score(X)
        us = (time.perf_counter() - t0) / len(X) * 1e6
        flagged = s > b["threshold"]
        fprs, tprs, _ = roc_curve(y, s)
        res[name] = {
            "kind": b["kind"], "auc": roc_auc_score(y, s), "ap": average_precision_score(y, s),
            "recall": float(flagged[y == 1].mean()), "fpr": float(flagged[y == 0].mean()),
            "r_at": [float(tprs[max(np.searchsorted(fprs, t, side="right") - 1, 0)]) for t in FPR_POINTS],
            "us": us, "flagged": flagged,
        }
    print("\n%-12s%-14s%8s%8s%9s%8s%9s%9s%9s%11s%12s" % (
        "model", "loại", "AUC", "PR-AUC", "recall", "FPR", "R@0.1%", "R@0.5%", "R@1%", "µs/dòng", "dòng/s/lõi"))
    for n, r in res.items():
        print("%-12s%-14s%8.3f%8.3f%8.1f%%%7.2f%%%8.1f%%%8.1f%%%8.1f%%%11.1f%12s" % (
            n, r["kind"], r["auc"], r["ap"], 100 * r["recall"], 100 * r["fpr"],
            100 * r["r_at"][0], 100 * r["r_at"][1], 100 * r["r_at"][2], r["us"],
            format(int(1e6 / max(r["us"], 1e-9)), ",")))

    print("\nRecall theo nhãn tấn công (tại ngưỡng của từng model):")
    print("%-22s" % "nhãn" + "".join("%12s" % n for n in res))
    for lb in sorted(set(L[y == 1])):
        m = L == lb
        print("%-22s" % lb + "".join("%11.1f%%" % (100 * r["flagged"][m].mean()) for r in res.values()))
    print("\nLưu ý: model có giám sát (xgboost, lightgbm) chỉ công bằng khi đợt này KHÔNG dùng để train.")


# ======================================================================
# 10. PIPELINE THỜI GIAN THỰC: 1 model active + các model shadow
# ======================================================================
class AnomalyPipeline(BasePipeline):
    """active: model quyết định alert thật (mode=active). shadow: chạy song song, alert mức thấp (mode=shadow).
    Đổi nóng bằng file điều khiển {"active": "...", "shadow": [...]}, nạp lại trong ~5 giây.
    Khởi động: shadow thiếu bundle bị bỏ qua (có cảnh báo); active bắt buộc nạp được.
    Đổi nóng: bundle nào thiếu/lỗi/khác profile thì giữ cấu hình cũ. Hàng đợi quá tải: tự bỏ qua model shadow."""
    integration = "anomaly-ids"

    def __init__(self, models_dir, active, shadow, control_path, min_flows=3, shed_queue=20000, **kw):
        super().__init__(**kw)
        self.models_dir, self.control_path = Path(models_dir), control_path
        self.min_flows, self.shed_queue = min_flows, shed_queue
        self.bundles, self.active, self.shadow = {}, None, []
        self._ctl_mtime, self._last_ctl = 0.0, 0.0
        self._set_models(active, shadow, strict=False)
        self._check_control()                       # file điều khiển (nếu có) ghi đè tham số dòng lệnh
        self.stats["anomalous_flows"] = {}
        self.stats["model_time_s"] = {}

    def _bundle(self, name):
        if name not in DETECTORS:                   # allowlist: không cho tên tuỳ ý thành đường dẫn
            raise ValueError("model không hợp lệ: %r" % name)
        b = self.bundles.get(name)
        if b is None:
            b = load_bundle(bundle_path(self.models_dir, name))
            if b["profile"] != self.profile.name:
                raise ValueError("model %s thuộc profile %s, pipeline đang chạy profile %s"
                                 % (name, b["profile"], self.profile.name))
            self.bundles[name] = b
        return b

    def _set_models(self, active, shadow, strict=True):
        shadow = [s for s in shadow if s != active]
        self._bundle(active)                        # active bắt buộc nạp được
        ok = []
        for n in shadow:
            try:
                self._bundle(n)
                ok.append(n)
            except Exception as e:
                if strict:
                    raise
                log.warning("Bỏ qua model shadow %s: %s", n, e)
        self.active, self.shadow = active, ok
        self.bundles = {k: v for k, v in self.bundles.items() if k in [active] + ok}
        log.info("Model: active=%s shadow=%s", self.active, self.shadow)

    def _check_control(self):
        now = time.time()
        if now - self._last_ctl < 5:
            return
        self._last_ctl = now
        try:
            m = os.stat(self.control_path).st_mtime
        except FileNotFoundError:
            return
        if m == self._ctl_mtime:
            return
        self._ctl_mtime = m
        try:
            with open(self.control_path) as f:
                c = json.load(f)
            self._set_models(c["active"], list(c.get("shadow", [])), strict=True)
        except Exception:
            log.exception("File điều khiển không hợp lệ hoặc thiếu bundle: giữ cấu hình cũ")

    def process_batch(self, X, metas):
        self._check_control()
        shed = self.q.qsize() > self.shed_queue
        for name in [self.active] + ([] if shed else self.shadow):
            b = self.bundles[name]
            det = b["detector"]
            t0 = time.perf_counter()
            s = det.score(X)
            self.stats["model_time_s"][name] = round(
                self.stats["model_time_s"].get(name, 0.0) + time.perf_counter() - t0, 2)
            thr, ref = b["threshold"], b["score_ref"]
            bad = np.where(s > thr)[0]
            self.stats["anomalous_flows"][name] = self.stats["anomalous_flows"].get(name, 0) + int(len(bad))
            mode = "active" if name == self.active else "shadow"
            for i in bad:
                sensor, src, dst, dport, proto, ts = metas[i]
                e = self.aggregate((src, sensor, name, mode), ts, dst, dport, proto)
                e["kind"] = b["kind"]
                e["conf"] = max(e.get("conf", 0.0), float(np.clip((s[i] - thr) / (ref - thr), 0.0, 1.0)))
                if s[i] > e.get("max_score", -np.inf):
                    e["max_score"] = float(s[i])
                    e["top"] = det.explain(X[i])

    def keep(self, key, e):
        return e["count"] >= self.min_flows            # bỏ nhiễu lẻ tẻ

    def alert_fields(self, key, e):
        return {"alert_type": "anomaly", "ml_model": key[2], "mode": key[3], "model_kind": e["kind"],
                "anomaly_score": round(e["max_score"], 4), "anomaly_confidence": round(e["conf"], 3),
                "top_features": e["top"]}


def cmd_run(a):
    b0 = load_bundle(bundle_path(a.models_dir, a.model))
    profile = PROFILES[b0["profile"]]
    if a.profile not in ("auto", profile.name):
        sys.exit("--profile %s không khớp profile của bundle (%s)" % (a.profile, profile.name))
    o = make_opts(b0["opts"])
    iter_factory, eve, port = None, a.eve, a.syslog_port
    if profile.source == "eve":
        if eve is None and not port:
            a._p.error("profile suricata cần --eve hoặc --syslog-port")
    elif profile.source == "pcap":
        if not a.pcap:
            a._p.error("profile %s cần --pcap FILE hoặc --pcap - (đọc từ stdin, vd tcpdump -U -w -)" % profile.name)
        iter_factory = lambda: iter_pcap(a.pcap)
    else:
        if not a.telemetry:
            a._p.error("profile telemetry cần --telemetry FILE hoặc --telemetry - (stdin)")
        iter_factory = lambda: iter_telemetry(a.telemetry, o)
    AnomalyPipeline(a.models_dir, a.model, a.shadow, a.control, a.min_flows,
                    alerts_path=a.alerts, profile=profile, opts=b0["opts"], eve_patterns=eve,
                    syslog_port=port, allowed_ips=a.allowed_ip, iter_factory=iter_factory,
                    batch_size=a.batch_size, max_wait=a.max_wait, agg_window=a.agg_window).start()


# ======================================================================
# 11. DÒNG LỆNH
# ======================================================================
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    iot_p = argparse.ArgumentParser(add_help=False)
    iot_p.add_argument("--profile", choices=list(PROFILES), default="suricata")
    iot_p.add_argument("--window-packets", type=int, default=10, help="(ciciot2023) số gói mỗi cửa sổ")
    iot_p.add_argument("--min-packets", type=int, default=3, help="(ciciot2023) số gói tối thiểu khi xả cửa sổ dở")
    iot_p.add_argument("--window-seconds", type=float, default=None,
                       help="(iotwin, telemetry) độ dài cửa sổ thời gian; mặc định iotwin 10s, telemetry 60s")
    iot_p.add_argument("--ts-col", default="ts", help="(telemetry) cột thời gian")
    iot_p.add_argument("--device-col", default="device", help="(telemetry) cột thiết bị")
    iot_p.add_argument("--value-col", default="value", help="(telemetry) cột giá trị")

    # --- collect ---
    c = sub.add_parser("collect", parents=[iot_p], help="dữ liệu thô -> baseline.npz")
    c.add_argument("--input", nargs="+", required=True, help="eve.json (suricata), PCAP (iot), log cảm biến (telemetry); '-' = stdin")
    c.add_argument("--out", default="baseline.npz")
    c.add_argument("--follow", action="store_true", help="(suricata) thu live")
    c.add_argument("--hours", type=float, default=48)
    c.add_argument("--keep-alerted", action="store_true", help="(suricata) giữ cả flow Suricata đã alert")
    c.add_argument("--exclude-ip", nargs="*", default=[], help="IP loại khỏi baseline")
    c.set_defaults(fn=cmd_collect)

    # --- extract ---
    x = sub.add_parser("extract", parents=[iot_p], help="dữ liệu thô -> CSV feature kiểu dataset IoT")
    x.add_argument("--input", nargs="+", required=True)
    x.add_argument("--out", required=True)
    x.add_argument("--windows", help="attack_windows.csv để gán nhãn cột `label`")
    x.add_argument("--label", help="nhãn gán cho mọi dòng (nếu không có --windows)")
    x.add_argument("--benign-label", help="nhãn cho dòng ngoài cửa sổ tấn công (mặc định BenignTraffic cho ciciot2023, benign cho còn lại)")
    x.add_argument("--meta", action="store_true", help="thêm cột ts, src_ip, dst_ip, src_port, dst_port")
    x.add_argument("--slack", type=float, default=120.0)
    x.set_defaults(fn=cmd_extract)

    # --- train ---
    t = sub.add_parser("train", help="train một hoặc tất cả mô hình")
    t.add_argument("--model", choices=list(DETECTORS) + ["all"], required=True)
    t.add_argument("--data", default="baseline.npz")
    t.add_argument("--run", nargs=2, action="append", metavar=("DỮ_LIỆU", "WINDOWS"),
                   help="đợt tấn công có nhãn (bắt buộc cho xgboost, lightgbm)")
    t.add_argument("--models-dir", default="models")
    t.add_argument("--holdout", type=float, default=0.2)
    t.add_argument("--max-holdout", type=int, default=20000)
    t.add_argument("--target-fpr", type=float, default=0.005)
    t.add_argument("--slack", type=float, default=120.0)
    t.add_argument("--seed", type=int, default=42)
    t.set_defaults(fn=cmd_train)

    # --- evaluate ---
    e = sub.add_parser("evaluate", help="so sánh các bundle trên một đợt tấn công thử")
    e.add_argument("--models", nargs="+", default=list(DETECTORS), choices=list(DETECTORS))
    e.add_argument("--input", nargs="+", required=True)
    e.add_argument("--windows", required=True)
    e.add_argument("--models-dir", default="models")
    e.add_argument("--max-attack", type=int, default=20000)
    e.add_argument("--max-benign", type=int, default=80000)
    e.add_argument("--slack", type=float, default=120.0)
    e.add_argument("--seed", type=int, default=42)
    e.set_defaults(fn=cmd_evaluate)

    # --- run ---
    r = sub.add_parser("run", help="chạy thời gian thực, ghi alert cho Wazuh")
    r.add_argument("--profile", default="auto", choices=["auto"] + list(PROFILES))
    r.add_argument("--models-dir", default="models")
    r.add_argument("--model", default="iforest", choices=list(DETECTORS), help="model active")
    r.add_argument("--shadow", nargs="*", default=[], choices=list(DETECTORS))
    r.add_argument("--control", default="/etc/anomaly-ids/active_model.json")
    r.add_argument("--min-flows", type=int, default=3, help="số dòng tối thiểu trong cửa sổ mới phát alert")
    r.add_argument("--alerts", default="/var/log/anomaly-ids/alerts.json")
    r.add_argument("--eve", nargs="*", default=None, help="(suricata) glob eve.json cục bộ")
    r.add_argument("--syslog-port", type=int, default=None, help="(suricata) nhận syslog")
    r.add_argument("--allowed-ip", nargs="*", default=None, help="IP firewall được phép gửi syslog")
    r.add_argument("--pcap", nargs="+", default=None, help="(profile PCAP) file PCAP hoặc '-' (stdin)")
    r.add_argument("--telemetry", nargs="+", default=None, help="(profile telemetry) file log hoặc '-' (stdin)")
    r.add_argument("--batch-size", type=int, default=256)
    r.add_argument("--max-wait", type=float, default=0.5)
    r.add_argument("--agg-window", type=float, default=10.0)
    r.set_defaults(fn=cmd_run, _p=r)

    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
    a.fn(a)


if __name__ == "__main__":
    main()
