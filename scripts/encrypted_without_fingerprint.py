"""Post-hoc diagnostic: the encrypted evaluation without the fingerprint detector (separate view).

    python3 scripts/encrypted_without_fingerprint.py

Same fit, calibration and test data as scripts/encrypted_eval.py; only the beacon, volume and anomaly
detectors count. Not part of the pre-registered results.
"""
import collections
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'scripts'))

import encrypted_eval as E  # noqa: E402
from ngfw.models import encrypted as enc  # noqa: E402
names=[n for n,_,_ in E.sources()]
F={n:E.load(n)['flows'] for n in names}
c20=F['ctu20']; t0,t1=c20[0]['ts'],c20[-1]['ts']; cut=t0+.7*(t1-t0)
tr=[f for n in names if n.startswith('enc-train') for f in F[n] if f['label']=='BENIGN']
cal=[f for n in names if n.startswith('enc-cal') for f in F[n] if f['label']=='BENIGN']
base=enc.FingerprintBaseline().fit(tr+cal+c20)
m=enc.EncryptedAnomalyModel().fit(tr+[f for f in c20 if f['ts']<cut]); m.calibrate(cal+[f for f in c20 if f['ts']>=cut])
A=enc.EncryptedAnalyzer(base,m)
tot=collections.defaultdict(lambda:[0,0]); fa=[0,0]
for n in names:
    if not n.startswith('enc-test'): continue
    for f,v in zip(F[n],A.analyze(F[n])):
        hit=any(d in v['fired'] for d in ('beacon','volume','anomaly'))
        if f['label']=='BENIGN': fa[0]+=hit; fa[1]+=1
        elif f['label']: tot[f['tool']][0]+=hit; tot[f['tool']][1]+=1
out={t:round(a/b,4) for t,(a,b) in sorted(tot.items())}
out['mean_over_tools']=round(sum(out.values())/len(out),4); out['normal_flagged']=f'{fa[0]}/{fa[1]}'
print(json.dumps(out))
json.dump({'note':'Post-hoc diagnostic, separate view: recall and lab false alarms with the fingerprint detector left out (beacon, volume and anomaly model only). Not part of the pre-registered results.','recall':out},open(os.path.join(ROOT, 'artifacts', 'experiments', 'encrypted', 'without-fingerprint.json'), 'w'),indent=1)
