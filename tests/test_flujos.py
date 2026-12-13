import os, json, io, contextlib
os.environ["DRY_RUN"]="1"
import sys; sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import check_vulns as cv
from datetime import timedelta
hace = (cv.now_utc()-timedelta(days=2)).isoformat()
KEV = {"CVE-2026-9001": {"cveID":"CVE-2026-9001","vendorProject":"Microsoft","product":"Windows","vulnerabilityName":"Microsoft Windows SMB Remote Code Execution Vulnerability","shortDescription":"Windows SMB allows remote code execution.","dateAdded":"2026-12-12","dueDate":"2027-01-02","knownRansomwareCampaignUse":"Known","requiredAction":"Apply mitigations per vendor instructions."}}
estado = {"parche": False, "regla": False}
cv.detect_kev = lambda s: (KEV, [])
cv.detect_nvd = lambda s: ({}, [])
def fake_validate(cid, k, n):
    if cid == "CVE-2026-9002": return ["CVE.org"], {}
    return ["CVE.org","NVD","CISA KEV"], {"kev": KEV.get(cid), "cveorg": {"cveMetadata":{"assignerShortName":"microsoft"}}, "nvd": {"metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]}}}
cv.validate = fake_validate
cv.gather_info = lambda cid,k,n: fake_validate(cid,k,n)[1]
cv.msrc_query = lambda cid: (True, [{"product":"Windows Server 2022","customerActionRequired":True,"kbArticles":([{"articleName":"5050001","articleUrl":"https://support.microsoft.com/help/5050001","fixedBuildNumber":"10.0.20348.3000","rebootRequired":"Yes"}] if estado["parche"] else [])}])
def fake_trend(cid):
    return True, ([{"id":"1012999","nombre":"Microsoft Windows SMB RCE (CVE-2026-9001)","dsru":"26-050 (December 15, 2026)","url":"https://www.trendmicro.com/vinfo/us/threat-encyclopedia/vulnerability/9999/x"}] if estado["regla"] else [])
cv.trend_rules = fake_trend
import tempfile
cv.STATE_FILE = os.path.join(tempfile.mkdtemp(), "state.json")
def run():
    out = io.StringIO()
    with contextlib.redirect_stdout(out): cv.main()
    return out.getvalue()
json.dump({"kev_seen":["x"],"pending":{"CVE-2026-9001":hace,"CVE-2026-9002":hace}}, open(cv.STATE_FILE,"w"))
o1 = run(); s1 = json.load(open(cv.STATE_FILE))
assert "PENDIENTE - Microsoft aun no lanza parche" in o1 and "no publica regla IPS" in o1, o1
assert "CVE-2026-9002" in s1["pending"] and "CVE-2026-9001" in s1["sin_parche"] and "CVE-2026-9001" in s1["sin_regla_trend"]
print("1) Explotada sin parche ni regla -> PENDIENTE + vigilancia: OK; 1 sola fuente queda pendiente: OK")
o2 = run(); assert "MENSAJE" not in o2; print("2) Sin cambios -> no envia nada: OK")
estado["parche"] = True; estado["regla"] = True
o3 = run(); s3 = json.load(open(cv.STATE_FILE))
assert "YA HAY PARCHE" in o3 and "KB5050001" in o3 and "TREND MICRO publico proteccion" in o3 and "1012999" in o3
assert not s3["sin_parche"] and not s3["sin_regla_trend"]
print("3) Sale parche y regla Trend -> avisos y se retiran de vigilancia: OK")

