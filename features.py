"""Flow features using CICIDS2017 names and units (microseconds, payload bytes)."""
import numpy as np
from scapy.all import IP, IPv6, TCP, UDP

TIMEOUT = 120  # max flow length, seconds
IDLE = 15      # live only: emit a flow after this much silence

def stats(v):
    if not v: return 0, 0, 0, 0
    return max(v), min(v), float(np.mean(v)), float(np.std(v, ddof=1)) if len(v) > 1 else 0

def gaps(t):
    return [(b - a) * 1e6 for a, b in zip(t, t[1:])]

class Flow:
    def __init__(self, src, sport, dst, dport, t):
        self.src, self.sport, self.dst, self.dport = src, sport, dst, dport
        self.start = self.last = t
        self.times, self.t = [], ([], [])
        self.size, self.win = ([], []), [-1, -1]

    def add(self, t, d, payload, window):
        self.times.append(t); self.t[d].append(t); self.size[d].append(payload)
        if window is not None and self.win[d] == -1: self.win[d] = window
        self.last = t

    def features(self):
        dur = (self.last - self.start) * 1e6
        total = sum(self.size[0]) + sum(self.size[1])
        f = {"Flow Duration": dur,
             "Flow Bytes/s": total / dur * 1e6 if dur else 0,
             "Flow Packets/s": len(self.times) / dur * 1e6 if dur else 0}
        mx, mn, mean, std = stats(gaps(self.times))
        f.update({"Flow IAT Mean": mean, "Flow IAT Std": std,
                  "Flow IAT Max": mx, "Flow IAT Min": mn})
        for d, p, count, length in ((0, "Fwd", "Total Fwd Packets", "Total Length of Fwd Packets"),
                                    (1, "Bwd", "Total Backward Packets", "Total Length of Bwd Packets")):
            f[count], f[length] = len(self.size[d]), sum(self.size[d])
            for name, val in zip(("Max", "Min", "Mean", "Std"), stats(self.size[d])):
                f[f"{p} Packet Length {name}"] = val
            g = gaps(self.t[d])
            mx, mn, mean, std = stats(g)
            f.update({f"{p} IAT Total": sum(g), f"{p} IAT Mean": mean, f"{p} IAT Std": std,
                      f"{p} IAT Max": mx, f"{p} IAT Min": mn})
        f["Init_Win_bytes_forward"], f["Init_Win_bytes_backward"] = self.win
        return f

FEATURES = list(Flow(0, 0, 0, 0, 0).features())

class FlowTable:
    def __init__(self, on_flow):
        self.flows, self.on_flow, self.swept = {}, on_flow, 0

    def process(self, pkt):
        ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
        l4 = pkt.getlayer(TCP) or pkt.getlayer(UDP)
        if ip is None or l4 is None: return
        t = float(pkt.time)
        total = ip.len - ip.ihl * 4 if ip.version == 4 else ip.plen  # ignores Ethernet padding
        tcp = isinstance(l4, TCP)
        payload = max(total - (l4.dataofs * 4 if tcp else 8), 0)
        a, b = (ip.src, l4.sport), (ip.dst, l4.dport)
        key = (tcp, *sorted([a, b]))
        flow = self.flows.get(key)
        if flow and t - flow.start > TIMEOUT:
            self.on_flow(self.flows.pop(key)); flow = None
        if flow is None:
            flow = self.flows[key] = Flow(*a, *b, t)
        flow.add(t, 0 if a == (flow.src, flow.sport) else 1, payload, l4.window if tcp else None)
        if tcp and (l4.flags.F or l4.flags.R):
            self.on_flow(self.flows.pop(key))
        if t - self.swept > 1:
            self.flush(t)

    def flush(self, now=None):
        for k, f in list(self.flows.items()):
            if now is None or now - f.last > IDLE:
                self.on_flow(self.flows.pop(k))
        if now: self.swept = now
