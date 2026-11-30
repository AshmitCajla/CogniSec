import sys; sys.path.insert(0, "/repo")
import numpy as np, pandas as pd
from collections import Counter
from ngfw.data.synthetic import TrafficGenerator
from ngfw.models.engine import DetectionEngine
from ngfw.dataplane.flowtracker import FlowTracker, Packet
from ngfw.data.schema import *
eng = DetectionEngine.load("/repo/artifacts/model")

def conn(port, gap_ms, req=300, resp=1200, n=3, proto="tcp"):
    """Ordinary client/server exchange built as packets, run through the production tracker."""
    t = FlowTracker(); ts = 1000.0; out = []
    def p(fwd, ln, **k):
        nonlocal ts; ts += gap_ms/1000
        a = dict(src="10.1.1.2", dst="10.2.2.2", sport=40000, dport=port) if fwd else dict(src="10.2.2.2", dst="10.1.1.2", sport=port, dport=40000)
        _, d = t.observe(Packet(ts=ts, proto=proto, length=ln, window=64240, **a, **k))
        if d: out.append(d)
    p(True,60,syn=True); p(False,60,syn=True,ack=True); p(True,52,ack=True)
    for _ in range(n):
        p(True,req,ack=True,psh=True); p(False,resp,ack=True,psh=True); p(True,52,ack=True)
    p(True,52,fin=True,ack=True); p(False,52,fin=True,ack=True)
    return out[0]

def score(f, tls=None):
    row = dict(f["features"]); row.update(tls or {}); row.update(src_ip=f["src_ip"], dst_ip=f["dst_ip"], flow_id="x")
    S = np.zeros((1,SEQ_LEN,SEQ_CHANNELS),np.float32); k=len(f["packet_sizes"])
    S[0,:k,0]=np.array(f["packet_sizes"])/1500; S[0,:k,1]=np.log1p(f["packet_iats_ms"])/10
    d = eng.predict(pd.DataFrame([row]), S)[0]; return d.label, round(d.threat_score,3)
TLS = dict(is_encrypted=1,tls13=1,quic=0,cipher_suites_cnt=15,extensions_cnt=14,sni_entropy=3.2,cert_validity_days=365,cert_self_signed=0,ja3_rarity=.1,handshake_ms=35,beacon_score=0.1)
print("ordinary request/response connections, production extractor")
for port in (80,443,22,8080):
    for gap in (0.05,1,10,40):
        print(f" port={port:<5} gap={gap:<5}ms no-TLS-metadata={score(conn(port,gap))}  with-TLS-metadata={score(conn(port,gap),TLS)}")
df,_ = TrafficGenerator(seed=99).dataset(20000, label_noise=0)
print("\nport 80 labels in synthetic data:", dict(Counter(df[df.dst_port==80].label)))
b = df[df.label=="BENIGN"]
print("benign TCP iat_mean_ms min/p1/p50:", np.percentile(b[b.proto_tcp==1].iat_mean_ms,[0,1,50]).round(2))
print("non-encrypted port 443 flows:", int(((df.dst_port==443)&(df.is_encrypted==0)).sum()))
# how far do labels follow from a handful of non-behavioural columns?
from sklearn.tree import DecisionTreeClassifier
tr,te = df.iloc[:14000],df.iloc[14000:]
for name, cols in {"port+proto+is_encrypted":["dst_port","proto_tcp","is_encrypted"],
                   "flags only":["syn_cnt","ack_cnt","rst_cnt","fin_cnt","psh_cnt"],
                   "TLS metadata only":TLS_FEATURES}.items():
    m = DecisionTreeClassifier(max_depth=12,random_state=0,class_weight="balanced").fit(tr[cols],tr.label!="BENIGN")
    pr = m.predict(te[cols]); y=(te.label!="BENIGN").to_numpy()
    print(f"{name:26} attack recall={pr[y].mean():.3f} FPR={pr[~y].mean():.3f}")
