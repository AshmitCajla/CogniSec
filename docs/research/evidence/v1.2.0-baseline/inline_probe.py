import sys, time, threading, http.server; sys.path.insert(0, "/repo")
from ngfw.dataplane.inline import InlineEngine
from ngfw.dataplane.flowtracker import Packet
from ngfw.firewall.enforcer import Enforcer
from ngfw.soar.safety import SafetyController, Guardrails
from ngfw.state.store import MemoryStore
from ngfw.firewall.hosts import HostRegistry

def good(e, ts, dst, port, sport, src="10.0.0.5"):
    """A complete successful connection with data. Returns dropped packet count."""
    kw = dict(src=src, dst=dst, sport=sport, dport=port, proto="tcp"); rk = dict(src=dst, dst=src, sport=port, dport=sport, proto="tcp")
    v = [e.on_packet(Packet(ts=ts, length=60, syn=True, **kw)), e.on_packet(Packet(ts=ts+.01, length=60, syn=True, ack=True, **rk)),
         e.on_packet(Packet(ts=ts+.02, length=52, ack=True, **kw)), e.on_packet(Packet(ts=ts+.03, length=500, ack=True, psh=True, **kw)),
         e.on_packet(Packet(ts=ts+.04, length=1400, ack=True, psh=True, **rk)), e.on_packet(Packet(ts=ts+.05, length=52, ack=True, fin=True, **kw)),
         e.on_packet(Packet(ts=ts+.06, length=52, ack=True, fin=True, **rk))]
    return v.count("DROP")
def new(store=None):
    return InlineEngine(enforcer=Enforcer(store=store), safety=SafetyController("assisted", Guardrails(), store))
def show(t, e, drops): print(f"{t:58} dropped={drops} rules={[(r['action'], r['reason']) for r in e.fw.list()]}")

e = new(); show("1 web page: 20 successful HTTPS connections, 20 servers", e, sum(good(e, 1000+i*.2, f"93.184.216.{i+1}", 443, 40000+i) for i in range(20)))
e = new(); show("2 110 successful connections to one web server in 9 s", e, sum(good(e, 1000+i*.08, "10.0.1.1", 443, 40000+i) for i in range(110)))
e = new(); show("3 14 successful PostgreSQL connections in 14 s", e, sum(good(e, 1000+i, "10.0.1.1", 5432, 40000+i) for i in range(14)))
st = MemoryStore(); HostRegistry(store=st).trust("10.0.0.5", by="admin"); e = new(st)
show("4 same as 3, from a host the administrator trusted", e, sum(good(e, 1000+i, "10.0.1.1", 5432, 40000+i) for i in range(14)))

class Slow(http.server.BaseHTTPRequestHandler):
    def do_POST(self): time.sleep(3); self.send_response(200); self.end_headers()
    def log_message(self, *a): pass
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 8099), Slow); threading.Thread(target=srv.serve_forever, daemon=True).start()
from ngfw.dataplane.nfqueue import _ml_poster
post = _ml_poster("http://127.0.0.1:8099/", batch=5)
e = InlineEngine(enforcer=Enforcer(), on_flow=post); worst = 0
for i in range(5):
    t = time.perf_counter(); good(e, 1000+i, "10.0.1.1", 443, 41000+i); worst = max(worst, time.perf_counter()-t)
print(f"5 slow API (3 s): longest time packets were held in the packet path = {worst:.2f}s")
srv.shutdown(); srv.server_close()
post = _ml_poster("http://127.0.0.1:8099/", batch=2); post({"a":1}); post({"a":2}); post.flush()
print("6 API down: 2 flows submitted; kept for retry =", len(post.__closure__[0].cell_contents) if isinstance(post.__closure__[0].cell_contents, list) else [len(c.cell_contents) for c in post.__closure__ if isinstance(c.cell_contents, list)])
