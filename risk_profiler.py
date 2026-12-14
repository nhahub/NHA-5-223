
import json, math, os

HERE = os.path.dirname(os.path.abspath(__file__))
# model output from ML/2_risk_profiler_model.py  +  rules shared with the web page
MODEL_PATH = os.environ.get("VP_MODEL", os.path.join(HERE, "..", "Data", "risk_profiler_model.json"))
RULES_PATH = os.path.join(HERE, "risk_profiler_rules.json")

M = json.load(open(MODEL_PATH, encoding="utf-8"))
R = json.load(open(RULES_PATH, encoding="utf-8"))
C = M["cwe"]
MAX_P = max(v["pred27"] for v in C.values())
MAX_X = max(v["expl"] for v in C.values())
MAX_E = max((v["epss"] or 0) for v in C.values())

def plain_name(c):
    return R["PLAIN"].get(c) or R["INFO"].get(c, [c])[0]

def score(p):
    
    rel, why = {}, {}
    for src, table, w in (("sys", R["SYS"], 1.0), ("stk", R["STK"], 0.6), ("fea", R["FEA"], 0.8)):
        for k in p.get(src, []):
            label, nums = table[k]
            for n in nums:
                c = f"CWE-{n}"
                if c not in C:
                    continue
                rel[c] = rel.get(c, 0) + w
                why.setdefault(c, [])
                if label not in why[c]:
                    why[c].append(label)
    if not rel:
        return []
    mr = max(1, *rel.values())
    xw = {"rar": 1.3, "wk": 0.8}.get(p.get("pat", "mo"), 1.0)
    out = []
    for c, r in rel.items():
        d = C[c]
        L = math.log(d["pred27"]) / math.log(MAX_P)
        E = min(1, (0.5 * d["expl"] / MAX_X + 0.5 * (d["epss"] or 0) / MAX_E) * xw)
        S = (d["cvss"] or 5) / 10
        ex = 0.6 + 0.4 * d["net"] / 100 if p.get("net", "yes") == "yes" else 1 - 0.5 * d["net"] / 100
        s = min(100, 100 * min(1, r / mr) ** 0.5 * (0.4 * L + 0.35 * E + 0.25 * S) * ex * 1.25)
        out.append(dict(cwe=c, score=s, why=why[c], data=d))
    return sorted(out, key=lambda t: -t["score"])

def level(s):
    return "Critical" if s >= 70 else "High" if s >= 55 else "Medium" if s >= 40 else "Low"

def summary_text(p, top_n=5):
    r = score(p)[:top_n]
    if not r:
        return "Pick at least one thing you use or run."
    avg = sum(t["score"] for t in r) / len(r)
    lines = [f"🛡 VulnPulse forecast: {level(avg)} risk ({avg:.0f}/100)",
             f"Your biggest weak spot: {plain_name(r[0]['cwe'])}", ""]
    for i, t in enumerate(r, 1):
        d, info = t["data"], R["INFO"].get(t["cwe"], [t["cwe"], "", []])
        lines += [f"{i}. {plain_name(t['cwe'])} - {level(t['score'])} ({t['score']:.0f})",
                  f"   {info[1]}",
                  f"   ~{d['pred27']:,} new holes of this type expected in 2027 · {d['expl']:.1f}% already used by hackers",
                  f"   Fix: {info[2][0] if info[2] else '-'}", ""]
    lines.append("Know your weak spots before hackers do.")
    return "\n".join(lines)

if __name__ == "__main__":
    print(summary_text({"sys": ["web", "db"], "stk": ["php"], "fea": ["login", "form", "up", "adm"], "net": "yes", "pat": "mo"}))
