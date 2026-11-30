import sys, os, time, tempfile; sys.path.insert(0, "/repo")
from ngfw.zerotrust.pdp import *
from ngfw.zerotrust.ueba import UEBA
from ngfw.state.store import SQLiteStore, MemoryStore
P="/repo/config/policy.yaml"
pol = yaml.safe_load(open(P))
# 1 AI score alone -> session revoked
pdp = PolicyDecisionPoint(P, UEBA(), store=MemoryStore(), strict=True)
res, cfg = next((k,v) for k,v in pol["resources"].items() if not v.get("jit_only") and not v.get("require_mfa") and v["sensitivity"] in ("medium","high"))
role = next(r for r in cfg["roles"] if SENS_ORDER.index(pol["roles"][r]["max_sensitivity"])>=SENS_ORDER.index(cfg["sensitivity"]))
pdp.set_identity("asha", role); pdp.set_posture("lap1", True)
d = pdp.evaluate(AccessRequest("asha","", "lap1", res, cfg["actions"][0], mfa_passed=True))
pdp.ueba.observe_flow("asha", ts=time.time(), bytes_out=500, dst="1.1.1.1", device="lap1", threat_score=0.999)
print("1 AI-only score 0.999:", d.decision, res, cfg["sensitivity"], "risk", pdp.ueba.risk("asha"), "revoked ->", [r["reason"] for r in pdp.reevaluate_sessions()])
# 2 requester approves own request for someone else
jit = next(k for k,v in pol["resources"].items() if v.get("jit_only")); jr = pol["resources"][jit]["roles"][0]
pdp.set_identity("ravi", jr); pdp.ueba.profile("ravi").failed_auth = 5
g = pdp.request_jit("ravi", "", jit, [pol["resources"][jit]["actions"][0]], "needed", 10)
print("2 grant", g.status, "has requester field:", hasattr(g, "requested_by"), "-> approved by the requesting analyst:", pdp.approve_jit(g.grant_id, "analyst1").status if g.status=="PENDING" else "n/a")
# 3 stale posture
pdp.ueba.device_posture["lap1"]["ts"] = time.time()-3*365*86400; pdp.store.hset("zt_posture","lap1",pdp.ueba.device_posture["lap1"])
pdp.ueba.profile("asha").threat=0
print("3 posture 3 years old:", pdp.evaluate(AccessRequest("asha","", "lap1", res, cfg["actions"][0], mfa_passed=True)).decision)
# 4/5 restore vs emergency stop and revoked sessions
from ngfw import backup; from ngfw.audit import AuditLog; from ngfw.security.auth import Identity
t = tempfile.mkdtemp(); st = SQLiteStore(t+"/s.db"); a = AuditLog(t+"/a.jsonl"); a.append({"type":"x"})
idn = Identity(st); idn.add_user("root1","Long-Phrase-4411","admin"); tok = idn.start_session("root1","admin")
b = backup.create(st, a, P, t+"/b")
idn.revoke_sessions("root1"); st.hset("settings","enforcement",{"suspended":True})
import jwt; from ngfw.security.auth import _claims
print("4 before restore: suspended", st.hget("settings","enforcement"), "session valid:", idn.session_principal(_claims(tok)) is not None)
if hasattr(st,"close"): st.close()
backup.restore(b, t+"/s.db", t+"/a.jsonl"); st2 = SQLiteStore(t+"/s.db")
print("  after restore:  suspended", st2.hget("settings","enforcement"), "revoked session valid again:", Identity(st2).session_principal(_claims(tok)) is not None)
# 6 trusted host isolated by playbook
from ngfw.firewall.enforcer import Enforcer; from ngfw.soar.playbooks import *; from ngfw.soar.safety import *; from ngfw.firewall.hosts import HostRegistry
ms = MemoryStore(); HostRegistry(store=ms).trust("10.10.1.5"); fw = Enforcer(store=ms)
SOAREngine(fw, None, None, SafetyController("autonomous", Guardrails(), ms)).run(PLAYBOOK_BY_LABEL["BOTNET_C2"], {"label":"BOTNET_C2","confidence":.99,"src_ip":"10.10.1.5","dst_ip":"8.8.4.4","user":"-"})
print("6 trusted host 10.10.1.5 after playbook:", [(r["action"], r["src_ip"]) for r in fw.list() if r["src_ip"]=="10.10.1.5"])
# 7 unknown labels
from ngfw.data.loaders import _norm_label
print("7 unrecognised attack labels become:", {x: _norm_label(x) for x in ("Infiltration - Portscan","Botnet Ares","SSH-Patator - Attempted","totally-new-attack")})
