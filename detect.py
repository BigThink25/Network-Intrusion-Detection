"""Live:   python detect.py --iface "<name>"     Replay: python detect.py --pcap file.pcap"""
import argparse, ipaddress, json, socket, sys, time, urllib.request
from collections import defaultdict
import joblib, pandas as pd, psutil
import threading, traceback
from types import SimpleNamespace
from scapy.all import PcapReader, AsyncSniffer, IP, IPv6, TCP
from features import FlowTable, FEATURES

ap = argparse.ArgumentParser()
src = ap.add_mutually_exclusive_group(required=True)
src.add_argument("--iface"); src.add_argument("--pcap")
ap.add_argument("--threshold", type=float, default=0.8)
ap.add_argument("--geo", action="store_true", help="look up country/city of remote IPs (sends the IP to ip-api.com)")
ap.add_argument("--quiet", action="store_true", help="no beep")
args = ap.parse_args()

model = joblib.load("models/rf.pkl")
model.n_jobs = 1  # faster for one flow at a time
last_alert, ports = {}, defaultdict(dict)


LOCAL_IPS = {a.address for addrs in psutil.net_if_addrs().values() for a in addrs}
geo_cache = {}

def is_public(ip):
    try: return ipaddress.ip_address(ip).is_global
    except ValueError: return False

def where(ip):
    """Country/city (only with --geo) and hostname of a remote IP."""
    if ip in geo_cache: return geo_cache[ip]
    info = {"location": "Local network" if not is_public(ip) else "unknown", "host": ""}
    if is_public(ip):
        try: info["host"] = socket.gethostbyaddr(ip)[0]
        except Exception: pass
        if args.geo:
            try:
                url = f"http://ip-api.com/json/{ip}?fields=country,regionName,city,isp"
                d = json.load(urllib.request.urlopen(url, timeout=2))
                info["location"] = ", ".join(x for x in (d.get("city"), d.get("regionName"), d.get("country")) if x)
                info["isp"] = d.get("isp", "")
            except Exception: pass
    geo_cache[ip] = info
    return info

def local_process(flow):
    """Program and account on THIS machine that owns the connection (if still open)."""
    for c in psutil.net_connections(kind="inet"):
        if c.pid and c.laddr and c.laddr.port in (flow.sport, flow.dport) and c.laddr.ip in LOCAL_IPS | {"0.0.0.0", "::"}:
            try:
                p = psutil.Process(c.pid)
                return {"process": p.name(), "pid": c.pid, "local_user": p.username()}
            except Exception: pass
    return {}

def beep(severity):
    if args.quiet: return
    try:
        import winsound
        for _ in range(3 if severity == "HIGH" else 1):
            winsound.Beep(1800 if severity == "HIGH" else 1000, 400)
    except ImportError:
        sys.stdout.write("\a" * (3 if severity == "HIGH" else 1)); sys.stdout.flush()

def alert(kind, flow, score, severity):
    key = (kind, flow.src, flow.dst)
    if flow.last - last_alert.get(key, -1e9) < 60: return  # suppress repeats
    last_alert[key] = flow.last
    a = {"time": time.strftime("%F %T", time.localtime(flow.last)), "severity": severity,
         "type": kind, "src": flow.src, "dst": flow.dst, "dport": flow.dport,
         "score": round(float(score), 2)}
    remote = flow.dst if flow.src in LOCAL_IPS else flow.src
    a["remote"] = {"ip": remote, **where(remote)}
    a.update(local_process(flow))
    beep(severity)
    print(f"\n!!! {severity} ALERT: {kind} !!!\n" + "\n".join(f"  {k}: {v}" for k, v in a.items()), flush=True)
    #with open(#write output file here, "a") as fh: fh.write(json.dumps(a) + "\n")

syn_seen = defaultdict(dict)   # (src, dst) -> {dport: time}
stats = {"packets": 0, "flows": 0, "alerts": 0}
lock = threading.Lock()

def on_flow(flow):
    stats["flows"] += 1
    probs = model.predict_proba(pd.DataFrame([flow.features()])[FEATURES])[0]
    p = dict(zip(model.classes_, probs))
    score = 1 - p.pop("BENIGN", 0)
    if score >= args.threshold:
        alert(max(p, key=p.get), flow, score, "HIGH" if score >= 0.95 else "MEDIUM")

def scan_rule(pkt):
    """Port-scan rule on raw SYN packets: fires immediately, no waiting for flows to end."""
    ip, tcp = pkt.getlayer(IP) or pkt.getlayer(IPv6), pkt.getlayer(TCP)
    if ip is None or tcp is None or str(tcp.flags) != "S": return
    seen, t = syn_seen[(ip.src, ip.dst)], float(pkt.time)
    seen[tcp.dport] = t
    for d in [d for d, x in seen.items() if t - x > 30]: del seen[d]
    if len(seen) > 20:
        alert("PortScan (rule)", SimpleNamespace(src=ip.src, dst=ip.dst, sport=tcp.sport,
                                                 dport=tcp.dport, last=t), 1.0, "HIGH")

def handle(pkt):
    try:
        with lock:
            stats["packets"] += 1
            scan_rule(pkt)
            table.process(pkt)
    except Exception:
        traceback.print_exc()   # never let one bad packet kill the capture silently

table = FlowTable(on_flow)
if args.pcap:
    with PcapReader(args.pcap) as reader:
        for pkt in reader: handle(pkt)
else:
    sniffer = AsyncSniffer(iface=args.iface, prn=handle, store=False, filter="tcp or udp")
    sniffer.start()
    print("Monitoring... Ctrl+C to stop", flush=True)
    try:
        n = 0
        while True:
            time.sleep(1); n += 1
            with lock: table.flush(time.time())
            if n % 5 == 0:
                print(f"[status] packets seen: {stats['packets']}  flows analysed: {stats['flows']}", flush=True)
            if n == 10 and stats["packets"] == 0:
                print("WARNING: no packets captured - wrong interface name, or run as Administrator / check Npcap.", flush=True)
    except KeyboardInterrupt:
        sniffer.stop()
table.flush()
