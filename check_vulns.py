#!/usr/bin/env python3
"""
Alertas de vulnerabilidades a Telegram, validadas y con forma de parcharlas.

Deteccion (candidatas):
  - Vecert Analyzer (@VECERTRadar en X): ataques/filtraciones relacionados
    con Ecuador, desde data/vecert-ecuador.json (sin API/feed publico viable:
    analyzer.vecert.io y vecert.io bloquean con Cloudflare y X exige login;
    Tina actualiza el JSON con las publicaciones nuevas)
  - CISA KEV : vulnerabilidades con explotacion activa confirmada
  - NIST NVD : CVE recientes con CVSS >= MIN_CVSS (incluye las que NVD
               puntua dias despues de publicarlas)

Validacion (cada candidata se confirma contra fuentes oficiales):
  1. CVE.org  (CVE Program / MITRE)  -> registro en estado PUBLISHED
  2. NIST NVD                         -> existe y no esta "Rejected"
  3. CISA KEV                         -> aparece en el catalogo
  4. ENISA EUVD (Union Europea)       -> registro con la CVE como alias
  5. GitHub Advisory Database         -> existe advisory
  Solo se alerta si la CVE esta confirmada en >= MIN_SOURCES fuentes.

Mensaje (pensado para administradores de sistemas), una CVE por mensaje:
  - Que es, que afecta, que tan grave es y que tan facil es explotarla.
  - Proteccion Trend Micro Vision One:
      * Servidores  -> Deep Security / Server & Workload Protection (regla IPS)
      * Estaciones  -> Apex One / Endpoint Security (Vulnerability Protection)
    Tomado de las publicaciones "Deep Security Rule Update" de Trend Micro.
  - Al final: COMO PARCHARLO (KB de Microsoft, version corregida del
    fabricante, pasos, y medidas temporales si no hay parche).
  Si no hay parche: "PENDIENTE - Microsoft aun no lanza parche" (o el
  fabricante). Se vigila y se avisa cuando sale el parche o la regla de Trend.

Variables de entorno:
  TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID (obligatorias salvo DRY_RUN)
  NVD_API_KEY, GITHUB_TOKEN           (opcionales)
  MIN_CVSS (9.0) MIN_SOURCES (2) PENDING_DAYS (7) PATCH_WATCH_DAYS (45)
  NVD_MAX_AGE_DAYS (30)  DRY_RUN=1  SEND_SAMPLE (N = prueba con las ultimas N)
  Solo se alerta lo que se maneja: Microsoft, Linux, Apple (macOS/iOS), Mosyle y Android.
  TREND_LOOKUP (1 = consultar reglas de Trend Micro; 0 = desactivar)
"""
import html
import json
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone

import requests

# STATE_FILE permite guardar el estado fuera del repo (p. ej. en Linux con systemd).
STATE_FILE = os.environ.get("STATE_FILE") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "state.json")

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVEORG_URL = "https://cveawg.mitre.org/api/cve/{}"
EUVD_URL = "https://euvdservices.enisa.europa.eu/api/search"
GHSA_URL = "https://api.github.com/advisories"
MSRC_URL = "https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct"
TREND_SEARCH_URL = "https://www.trendmicro.com/vinfo/us/threat-encyclopedia/search/{}"
VECERT_FILE = os.environ.get("VECERT_FILE") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "data", "vecert-ecuador.json")


TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")
NVD_KEY = os.getenv("NVD_API_KEY", "")
GH_TOKEN = os.getenv("GITHUB_TOKEN", "")
MIN_CVSS = float(os.getenv("MIN_CVSS", "9.0"))
MIN_SOURCES = int(os.getenv("MIN_SOURCES", "2"))
PENDING_DAYS = int(os.getenv("PENDING_DAYS", "7"))
PATCH_WATCH_DAYS = int(os.getenv("PATCH_WATCH_DAYS", "45"))
NVD_MAX_AGE_DAYS = int(os.getenv("NVD_MAX_AGE_DAYS", "30"))
DRY_RUN = os.getenv("DRY_RUN", "") == "1"
TREND_LOOKUP = os.getenv("TREND_LOOKUP", "1") != "0"
# Revision real cada ~2 horas (pedido de Luis, 14/12/2026, para no consumir
# tokens/API de mas): el workflow despierta cada hora, pero la vuelta
# intermedia se omite sin consultar ninguna fuente. El margen de 110 min
# absorbe los retrasos del cron de GitHub para caer cerca de las 2 horas.
REVISION_MIN_GAP_SEG = int(os.getenv("REVISION_MIN_GAP_SEG", str(110 * 60)))

HTTP = requests.Session()
HTTP.headers.update({"User-Agent": "alertas-vulnerabilidades/3.0"})
BROWSER_UA = {"User-Agent": "Mozilla/5.0 (compatible; alertas-vulnerabilidades/3.0)"}


# ================================================================ utilidades
def now_utc():
    return datetime.now(timezone.utc)


def load_state():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE, encoding="utf-8") as f:
            return json.load(f)
    return {}


def save_state(state):
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, ensure_ascii=False)


# ================================================================ filtro de plataformas
# Solo lo que se maneja: Microsoft (Windows, Windows Server, Office, Exchange,
# Visual Studio... todo fabricante microsoft), Mosyle (MDM de Apple),
# Linux, Apple (macOS / iOS / iPadOS) y Android. Se decide por fabricante/producto
# (KEV y CPE de NVD), no por el texto libre, para no alertar productos de terceros
# que solo "corren en Windows/Linux" (ej. FortiClient for Windows, Cisco IOS).
LINUX_VENDORS = {
    "linux": "",                        # Linux kernel
    "redhat": "enterprise linux",
    "red hat": "enterprise linux",
    "canonical": "ubuntu",
    "debian": "debian linux",
    "suse": "linux enterprise",
    "rockylinux": "", "almalinux": "", "centos": "", "oracle": "oracle linux",
}


def plataforma(vendor, product):
    """'Microsoft' | 'Linux' | 'Apple' | 'Mosyle' | 'Android' | None"""
    v = (vendor or "").lower().replace("_", " ").strip()
    p = (product or "").lower().replace("_", " ").strip()
    if v == "microsoft":
        return "Microsoft"
    if v == "apple":
        return "Apple"
    if v == "mosyle" or "mosyle" in p:
        return "Mosyle"
    if v == "android" or "android" in p:
        return "Android"
    if v in LINUX_VENDORS and LINUX_VENDORS[v] in p:
        return "Linux"
    return None


# Respaldo cuando NVD aun no tiene CPE: patrones estrictos sobre la descripcion.
DESC_RE = [re.compile(x) for x in (
    r"\bmicrosoft\b", r"\bwindows server\b", r"\bwindows (?:1[01]|server)\b",
    r"\bapple\b", r"\bmacos\b", r"\bipados\b", r"(?<!cisco )\bios\b(?! xe| xr)",
    r"\bandroid\b", r"\bmosyle\b", r"\blinux kernel\b", r"\bred hat enterprise linux\b", r"\bubuntu\b",
)]


def matches_kev(v):
    return plataforma(v.get("vendorProject"), v.get("product")) is not None


def matches_nvd(cve):
    cpes = []
    for conf in (cve or {}).get("configurations", []):
        for node in conf.get("nodes", []):
            for cm in node.get("cpeMatch", []):
                f = cm.get("criteria", "").split(":")
                if len(f) > 4:
                    cpes.append((f[3], f[4]))
    if cpes:
        return any(plataforma(v, p) for v, p in cpes)
    t = en_desc(cve).lower()
    return any(rx.search(t) for rx in DESC_RE)


def esc(s):
    return html.escape(str(s or ""), quote=False)


def cut(s, n):
    s = re.sub(r"\s+", " ", s or "").strip()
    return s if len(s) <= n else s[: n - 3] + "..."


def cve_re(cid):
    """Coincidencia exacta (CVE-2024-2141 no debe coincidir con CVE-2024-21413)."""
    return re.compile(re.escape(cid) + r"(?!\d)", re.I)


def get(url, retries=3, **kw):
    """GET con reintentos ante 429/5xx. Devuelve Response o None."""
    kw.setdefault("timeout", 60)
    for i in range(retries):
        try:
            r = HTTP.get(url, **kw)
        except requests.RequestException:
            time.sleep(3 * (i + 1))
            continue
        if r.status_code in (429, 500, 502, 503, 504) or (r.status_code == 403 and "nvd" in url):
            time.sleep(6 * (i + 1))
            continue
        return r
    return None


def send_telegram(messages):
    for msg in messages:
        if DRY_RUN:
            print("----- MENSAJE TELEGRAM -----\n" + msg + "\n")
            continue
        payload = {"chat_id": CHAT_ID, "text": msg, "parse_mode": "HTML",
                   "disable_web_page_preview": True}
        url = f"https://api.telegram.org/bot{TOKEN}/sendMessage"
        r = requests.post(url, json=payload, timeout=30)
        if r.status_code == 429:
            time.sleep(r.json().get("parameters", {}).get("retry_after", 5) + 1)
            r = requests.post(url, json=payload, timeout=30)
        if r.status_code != 200:
            try:
                d = r.json()
            except ValueError:
                d = {}
            nuevo = d.get("parameters", {}).get("migrate_to_chat_id")
            pista = (f" -> el grupo cambio de ID; actualizar el secret con {nuevo}" if nuevo else "")
            raise RuntimeError(f"Telegram rechazo el mensaje ({r.status_code}): "
                               f"{d.get('description', r.text[:200])}{pista}")
        time.sleep(1.2)


def fit(msg, limit=4000):
    """Telegram admite 4096 caracteres; recorta sin romper etiquetas HTML."""
    if len(msg) <= limit:
        return msg
    lines, out = msg.split("\n"), []
    for ln in lines:
        if len("\n".join(out + [ln])) > limit - 40:
            out.append("<i>(mensaje recortado, ver enlaces)</i>")
            break
        out.append(ln)
    return "\n".join(out)


# ================================================================ NVD helpers
def nvd_headers():
    return {"apiKey": NVD_KEY} if NVD_KEY else {}


def cvss_info(cve):
    """(score, severidad, version, vector) priorizando la puntuacion Primary."""
    m = (cve or {}).get("metrics", {})
    for key, ver in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0")):
        lst = m.get(key) or []
        if lst:
            item = next((x for x in lst if x.get("type") == "Primary"), lst[0])
            d = item.get("cvssData", {})
            return float(d.get("baseScore", 0)), d.get("baseSeverity", ""), ver, d.get("vectorString", "")
    return 0.0, "", "", ""


def cveorg_cvss(rec):
    """CVSS declarado por el CNA en CVE.org (respaldo si NVD aun no puntua)."""
    conts = (rec or {}).get("containers", {})
    for c in [conts.get("cna", {})] + list(conts.get("adp", []) or []):
        for met in c.get("metrics", []) or []:
            for key, ver in (("cvssV4_0", "4.0"), ("cvssV3_1", "3.1"), ("cvssV3_0", "3.0")):
                d = met.get(key)
                if d and d.get("baseScore"):
                    return float(d["baseScore"]), d.get("baseSeverity", ""), ver, d.get("vectorString", "")
    return 0.0, "", "", ""


def cpe_text(cve):
    out = []
    for conf in (cve or {}).get("configurations", []):
        for node in conf.get("nodes", []):
            for cm in node.get("cpeMatch", []):
                out.append(cm.get("criteria", "").replace("_", " "))
    return " ".join(out)


def en_desc(cve):
    return next((d["value"] for d in (cve or {}).get("descriptions", []) if d.get("lang") == "en"), "")


def cna_desc(rec):
    cna = (rec or {}).get("containers", {}).get("cna", {})
    return next((d.get("value", "") for d in cna.get("descriptions", []) or []
                 if d.get("lang", "en").startswith("en")), "")


# ================================================================ deteccion
def detect_kev(state):
    """Devuelve (kev_index{cve: entry}, candidatas[cve])."""
    r = get(KEV_URL)
    if r is None or r.status_code != 200:
        raise RuntimeError(f"KEV no disponible ({getattr(r, 'status_code', 'sin respuesta')})")
    index = {v["cveID"]: v for v in r.json().get("vulnerabilities", []) if v.get("cveID")}

    seen = set(state.get("kev_seen", []))
    first_run = not seen
    cands = []
    for cid, v in index.items():
        if cid in seen:
            continue
        seen.add(cid)
        if first_run:  # primera ejecucion: solo lo agregado en los ultimos 3 dias
            try:
                added = datetime.strptime(v.get("dateAdded", ""), "%Y-%m-%d").replace(tzinfo=timezone.utc)
            except ValueError:
                continue
            if added < now_utc() - timedelta(days=3):
                continue
        if matches_kev(v):
            cands.append(cid)
    state["kev_seen"] = sorted(seen)
    return index, cands


def detect_nvd(state):
    """
    CVE modificadas en NVD desde la ultima ejecucion y publicadas hace menos de
    NVD_MAX_AGE_DAYS. Usar la fecha de modificacion captura las CVE que NVD
    puntua (CVSS) dias despues de publicarlas.
    """
    end = now_utc()
    last = state.get("nvd_last_check")
    start = datetime.fromisoformat(last) if last else end - timedelta(days=1)
    start = max(start, end - timedelta(days=119))
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"
    params = {"lastModStartDate": start.strftime(fmt), "lastModEndDate": end.strftime(fmt),
              "resultsPerPage": 2000, "startIndex": 0}
    items = []
    while True:
        r = get(NVD_URL, params=params, headers=nvd_headers(), timeout=90, retries=4)
        if r is None or r.status_code != 200:
            raise RuntimeError(f"NVD no disponible ({getattr(r, 'status_code', 'sin respuesta')})")
        data = r.json()
        items.extend(data.get("vulnerabilities", []))
        params["startIndex"] += params["resultsPerPage"]
        if params["startIndex"] >= data.get("totalResults", 0):
            break
        time.sleep(1 if NVD_KEY else 6)

    limite = end - timedelta(days=NVD_MAX_AGE_DAYS)
    index, cands = {}, []
    for it in items:
        c = it.get("cve", {})
        cid = c.get("id")
        if not cid or c.get("vulnStatus") == "Rejected":
            continue
        index[cid] = c
        try:
            pub = datetime.fromisoformat(c.get("published", "")).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        if pub < limite:
            continue
        if cvss_info(c)[0] >= MIN_CVSS and matches_nvd(c):
            cands.append(cid)
    state["nvd_last_check"] = end.isoformat()
    return index, cands


# ================================================================ validacion
def v_cveorg(cid):
    r = get(CVEORG_URL.format(cid), timeout=30)
    if r is None or r.status_code != 200:
        return False, None
    rec = r.json()
    return rec.get("cveMetadata", {}).get("state") == "PUBLISHED", rec


def v_nvd(cid, nvd_index):
    if cid in nvd_index:
        return True, nvd_index[cid]
    r = get(NVD_URL, params={"cveId": cid}, headers=nvd_headers(), timeout=60, retries=4)
    time.sleep(1 if NVD_KEY else 6)
    if r is None or r.status_code != 200:
        return False, None
    vulns = r.json().get("vulnerabilities", [])
    if not vulns:
        return False, None
    c = vulns[0].get("cve", {})
    if c.get("vulnStatus") == "Rejected":
        return False, None
    nvd_index[cid] = c
    return True, c


def v_euvd(cid):
    """ENISA EUVD: busca la CVE y exige que figure como alias exacto."""
    r = get(EUVD_URL, params={"text": cid, "size": 10}, timeout=30)
    if r is None or r.status_code != 200:
        return False, None
    try:
        items = r.json().get("items", [])
    except ValueError:
        return False, None
    for it in items:
        if cid.upper() in (it.get("aliases") or "").upper().split():
            return True, it
    return False, None


def v_ghsa(cid):
    headers = {"Accept": "application/vnd.github+json"}
    if GH_TOKEN:
        headers["Authorization"] = f"Bearer {GH_TOKEN}"
    r = get(GHSA_URL, params={"cve_id": cid}, headers=headers, timeout=30)
    if r is None or r.status_code != 200:
        return False
    try:
        return any(a.get("cve_id") == cid for a in r.json())
    except ValueError:
        return False


def validate(cid, kev_index, nvd_index):
    fuentes, info = [], {}
    ok, rec = v_cveorg(cid)
    if ok:
        fuentes.append("CVE.org")
        info["cveorg"] = rec
    ok, c = v_nvd(cid, nvd_index)
    if ok:
        fuentes.append("NVD")
        info["nvd"] = c
    if cid in kev_index:
        fuentes.append("CISA KEV")
        info["kev"] = kev_index[cid]
    ok, eu = v_euvd(cid)
    if ok:
        fuentes.append("ENISA EUVD")
        info["euvd"] = eu
    if v_ghsa(cid):
        fuentes.append("GitHub Advisory")
    return fuentes, info


def gather_info(cid, kev_index, nvd_index):
    """Datos para re-verificar (sin contar fuentes)."""
    info = {}
    ok, rec = v_cveorg(cid)
    if ok:
        info["cveorg"] = rec
    ok, c = v_nvd(cid, nvd_index)
    if ok:
        info["nvd"] = c
    if cid in kev_index:
        info["kev"] = kev_index[cid]
    return info


# ================================================================ Trend Micro
_trend_cache = {}


def _html_lines(fragment):
    t = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", fragment, flags=re.S | re.I)
    t = re.sub(r"<br\s*/?>|</(p|div|li|tr|h\d)>", "\n", t, flags=re.I)
    t = html.unescape(re.sub(r"<[^>]+>", " ", t))
    return [re.sub(r"[ \t\xa0]+", " ", ln).strip() for ln in t.split("\n") if ln.strip()]


def trend_rules(cid):
    """
    Busca la CVE en la Threat Encyclopedia de Trend Micro y lee las paginas
    "Deep Security Rule Update" (DSRU). Devuelve (consultado_ok, reglas) con
    reglas = [{id, nombre, dsru, url}] de la seccion Deep Packet Inspection (IPS).
    """
    if not TREND_LOOKUP:
        return False, []
    if cid in _trend_cache:
        return _trend_cache[cid]
    rx = cve_re(cid)
    r = get(TREND_SEARCH_URL.format(cid), headers=BROWSER_UA, timeout=40, retries=2)
    if r is None or r.status_code != 200:
        _trend_cache[cid] = (False, [])
        return _trend_cache[cid]
    results = re.findall(
        r"resultbox_title'><a href='([^']*/threat-encyclopedia/vulnerability/[^']+)'>([^<]+)</a>"
        r".*?resultbox_desc'>(.*?)</div>", r.text, re.S)
    # Primero las paginas cuyo resumen menciona la CVE; si ninguna, revisar las 3 primeras.
    con_cve = [x for x in results if rx.search(html.unescape(x[2]))]
    a_revisar = (con_cve or results)[:3]

    reglas, vistos = [], set()
    for url, titulo, _ in a_revisar:
        p = get(url, headers=BROWSER_UA, timeout=40, retries=2)
        if p is None or p.status_code != 200:
            continue
        seccion = ""
        for ln in _html_lines(p.text):
            if ln.endswith("Rules:"):
                seccion = ln
                continue
            m = re.match(r"^(\d{7})\*?\s*-\s*(.+)$", ln)
            if m and "Deep Packet Inspection" in seccion and rx.search(ln) and m.group(1) not in vistos:
                vistos.add(m.group(1))
                reglas.append({"id": m.group(1), "nombre": m.group(2).strip(),
                               "dsru": html.unescape(titulo).strip(), "url": url})
        time.sleep(0.5)
    _trend_cache[cid] = (True, reglas)
    return _trend_cache[cid]


def trend_lines(cid, otros=()):
    """Seccion Trend Micro. 'otros' = CVE adicionales a consultar (alertas agrupadas)."""
    if not TREND_LOOKUP:
        return [], False
    ok, reglas, vistos = False, [], set()
    for c in [cid] + [x for x in otros if x != cid]:
        o, rs = trend_rules(c)
        ok = ok or o
        for r in rs:
            if r["id"] not in vistos:
                vistos.add(r["id"])
                reglas.append(r)
    lines = ["🛡 <b>Proteccion Trend Micro Vision One</b>"]
    if reglas:
        ids = ", ".join(r["id"] for r in reglas)
        for r in reglas[:3]:
            lines.append(f"• Regla IPS <b>{esc(r['id'])}</b> - {esc(cut(r['nombre'], 160))}")
            lines.append(f"  Publicada en Deep Security Rule Update {esc(r['dsru'])}: {esc(r['url'])}")
        lines.append(f"• <b>Servidores (Deep Security / Server &amp; Workload Protection):</b> "
                     f"ejecutar <i>Recommendation Scan</i>, confirmar que la regla {esc(ids)} quede "
                     f"asignada en la politica y en modo <b>Prevent</b> (parche virtual mientras se aplica el parche real).")
        lines.append(f"• <b>Estaciones (Apex One / Endpoint Security):</b> actualizar el patron de "
                     f"<i>Vulnerability Protection</i> y verificar en la politica que la regla {esc(ids)} "
                     f"este disponible y en modo <b>Prevenir</b> (solo si la regla aplica a equipos de usuario).")
    elif ok:
        que = f"para estas CVE (revisadas las {1 + len(otros[:4])} mas graves)" if otros else "para esta CVE"
        lines.append(f"• Trend Micro aun <b>no publica regla IPS</b> (parche virtual) {que}. "
                     "Se avisara cuando salga (solo explotadas).")
        lines.append("• Mientras tanto: mantener actualizados los patrones de Deep Security y Apex One y "
                     "revisar detecciones en Vision One (Workbench).")
    else:
        lines.append("• No se pudo consultar Trend Micro en esta ejecucion.")
    lines.append(f"• Equipos afectados: Vision One &gt; Cyber Risk Exposure Management &gt; "
                 f"Vulnerabilidades, buscar <b>{esc(cid)}</b>.")
    lines.append(f"• Consulta: {esc(TREND_SEARCH_URL.format(cid))}")
    return lines, bool(reglas)


# ================================================================ mitigacion
def is_microsoft(cid, info):
    kev = info.get("kev") or {}
    if "microsoft" in (kev.get("vendorProject", "") or "").lower():
        return True
    rec = info.get("cveorg") or {}
    if (rec.get("cveMetadata", {}).get("assignerShortName", "") or "").lower() == "microsoft":
        return True
    cpes = cpe_text(info.get("nvd")).replace(" ", "_")
    return "cpe:2.3:a:microsoft:" in cpes or "cpe:2.3:o:microsoft:" in cpes


def msrc_query(cid):
    """Devuelve (consultado_ok, filas) del Security Update Guide."""
    r = get(MSRC_URL, params={"$filter": f"cveNumber eq '{cid}'"}, timeout=60)
    if r is None or r.status_code != 200:
        return False, []
    try:
        return True, r.json().get("value", [])
    except ValueError:
        return False, []


def msrc_kbs(rows):
    """Un elemento por KB, con todos los productos que corrige."""
    kbs = {}
    for row in rows:
        for kb in row.get("kbArticles") or []:
            name = (kb.get("articleName") or "").strip()
            url = kb.get("articleUrl") or kb.get("downloadUrl") or ""
            if not name and not url:
                continue
            if name.isdigit():
                name = "KB" + name
            e = kbs.setdefault(name or url, {"kb": name or url, "url": url, "productos": [],
                                             "build": kb.get("fixedBuildNumber") or "",
                                             "reinicio": kb.get("rebootRequired") or ""})
            prod = row.get("product", "")
            if prod and prod not in e["productos"]:
                e["productos"].append(prod)
    return list(kbs.values())


def refs_by_tag(info):
    """Referencias de NVD y CVE.org agrupadas: patch, advisory, mitigation."""
    out = {"patch": [], "advisory": [], "mitigation": []}

    def add(kind, url):
        if url and url not in out[kind]:
            out[kind].append(url)

    for ref in (info.get("nvd") or {}).get("references", []):
        tags = [t.lower() for t in ref.get("tags", [])]
        if "patch" in tags:
            add("patch", ref.get("url"))
        if "vendor advisory" in tags:
            add("advisory", ref.get("url"))
        if "mitigation" in tags:
            add("mitigation", ref.get("url"))
    conts = (info.get("cveorg") or {}).get("containers", {})
    for c in [conts.get("cna", {})] + list(conts.get("adp", []) or []):
        for ref in c.get("references", []) or []:
            tags = [t.lower() for t in ref.get("tags", []) or []]
            if "patch" in tags:
                add("patch", ref.get("url"))
            if "vendor-advisory" in tags:
                add("advisory", ref.get("url"))
            if "mitigation" in tags:
                add("mitigation", ref.get("url"))
    return out


def cna_text(info, field):
    cna = (info.get("cveorg") or {}).get("containers", {}).get("cna", {})
    vals = [x.get("value", "") for x in cna.get(field, []) or [] if x.get("lang", "en").startswith("en")]
    return " ".join(v.strip() for v in vals if v.strip())


def fixed_versions(info):
    """Versiones corregidas segun el CNA: 'Producto: actualizar a X o superior'."""
    out = []
    cna = (info.get("cveorg") or {}).get("containers", {}).get("cna", {})
    for a in cna.get("affected", []) or []:
        prod = f"{a.get('vendor', '')} {a.get('product', '')}".strip()
        for v in a.get("versions", []) or []:
            if v.get("status") == "affected" and v.get("lessThan") and v.get("lessThan") not in ("*", "-"):
                out.append(f"{prod}: actualizar a {v['lessThan']} o superior")
            elif v.get("status") == "unaffected" and v.get("version") not in (None, "", "*", "0"):
                out.append(f"{prod}: version {v['version']} ya corregida")
    return list(dict.fromkeys(out))


def get_mitigation(cid, info):
    """
    estado: DISPONIBLE | PENDIENTE | SIN_ACCION (servicio en la nube ya mitigado)
    fabricante: Microsoft | Otro
    """
    refs = refs_by_tag(info)
    m = {"estado": "PENDIENTE", "fabricante": "Otro", "kbs": [], "versiones": [],
         "enlaces": [], "workaround": [], "productos_ms": []}

    if is_microsoft(cid, info):
        m["fabricante"] = "Microsoft"
        ok, rows = msrc_query(cid)
        m["productos_ms"] = list(dict.fromkeys(r.get("product", "") for r in rows if r.get("product")))
        kbs = msrc_kbs(rows)
        if kbs:
            m["estado"] = "DISPONIBLE"
            m["kbs"] = kbs
        elif rows and all(r.get("customerActionRequired") is False for r in rows):
            m["estado"] = "SIN_ACCION"
        elif not ok and refs["patch"]:
            m["estado"] = "DISPONIBLE"  # MSRC no respondio: usar referencias Patch
            m["enlaces"] += refs["patch"][:3]
        m["enlaces"].append(f"https://msrc.microsoft.com/update-guide/vulnerability/{cid}")
    else:
        sol = cna_text(info, "solutions")
        m["versiones"] = fixed_versions(info)
        if refs["patch"] or sol or m["versiones"]:
            m["estado"] = "DISPONIBLE"
        if sol:
            m["solucion"] = cut(sol, 300)
        m["enlaces"] += refs["advisory"][:2] + [u for u in refs["patch"][:3] if u not in refs["advisory"][:2]]

    wa = cna_text(info, "workarounds")
    if wa:
        m["workaround"].append(cut(wa, 300))
    m["workaround"] += [u for u in refs["mitigation"][:2] if u not in m["enlaces"]]
    kev = info.get("kev")
    if kev and kev.get("requiredAction"):
        m["workaround"].append("CISA: " + cut(kev["requiredAction"], 220))
    return m


def patch_lines(cid, m):
    """Seccion final: COMO PARCHARLO."""
    lines = ["🔧 <b>COMO PARCHARLO</b>"]
    if m["estado"] == "SIN_ACCION":
        lines.append("✅ <b>No requiere accion:</b> es un servicio en la nube y Microsoft ya lo corrigio.")
    elif m["estado"] == "DISPONIBLE":
        lines.append("🟢 <b>Estado: PARCHE DISPONIBLE</b>")
    elif m["fabricante"] == "Microsoft":
        lines.append("⏳ <b>Estado: PENDIENTE - Microsoft aun no lanza parche</b>")
    else:
        lines.append("⏳ <b>Estado: PENDIENTE - el fabricante aun no publica parche</b>")

    paso = 1
    if m["kbs"]:
        lines.append(f"{paso}. Desplegar las actualizaciones (WSUS / Intune / SCCM / Windows Update):")
        for kb in m["kbs"][:6]:
            prods = ", ".join(kb["productos"][:2]) + (f" (+{len(kb['productos']) - 2})" if len(kb["productos"]) > 2 else "")
            extra = f" | build {kb['build']}" if kb["build"] else ""
            lines.append(f"   • <b>{esc(kb['kb'])}</b> - {esc(cut(prods, 110))}{esc(extra)}")
            if kb["url"] and not kb["kb"].startswith("KB"):
                lines.append(f"     {esc(kb['url'])}")
        if len(m["kbs"]) > 6:
            lines.append(f"   • ... y {len(m['kbs']) - 6} KB mas (ver MSRC)")
        lines.append("   (cada KB: https://support.microsoft.com/help/&lt;numero&gt;)")
        sin_kb = [p for p in m.get("productos_ms", []) if not any(p in kb["productos"] for kb in m["kbs"])]
        if sin_kb:
            lines.append(f"   • Sin KB (se actualizan solos / canal de Microsoft 365 Apps o Click-to-Run): "
                         f"{esc(', '.join(sin_kb[:4]))}")
        paso += 1
        if any((kb["reinicio"] or "").lower() in ("yes", "maybe") for kb in m["kbs"]):
            lines.append(f"{paso}. Programar reinicio: algunas actualizaciones lo requieren.")
            paso += 1
        lines.append(f"{paso}. Verificar en el inventario / Vision One que la version instalada sea igual "
                     f"o mayor al build corregido.")
        paso += 1
    if m.get("versiones"):
        lines.append(f"{paso}. Actualizar a la version corregida:")
        for v in m["versiones"][:6]:
            lines.append(f"   • {esc(v)}")
        paso += 1
    if m.get("solucion"):
        lines.append(f"{paso}. Indicacion del fabricante: {esc(m['solucion'])}")
        paso += 1
    if m["estado"] == "PENDIENTE":
        lines.append(f"{paso}. Aplicar las medidas temporales de abajo y la regla de Trend Micro si existe.")
        paso += 1
    if m["enlaces"]:
        lines.append("Boletin / descarga:")
        for u in m["enlaces"][:4]:
            lines.append(f"   • {esc(u)}")
    if m["workaround"]:
        lines.append("<i>Medidas temporales (workaround):</i>")
        for w in m["workaround"][:4]:
            lines.append(f"   • {esc(w)}")
    elif m["estado"] == "PENDIENTE":
        lines.append("<i>Sin workaround publicado aun. Se avisara cuando salga el parche.</i>")
    return lines


# ================================================================ mensajes
TIPOS = [
    ("remote code execution", "Ejecucion remota de codigo (RCE)"),
    ("code execution", "Ejecucion de codigo"),
    ("elevation of privilege", "Elevacion de privilegios"),
    ("privilege escalation", "Elevacion de privilegios"),
    ("authentication bypass", "Omision de autenticacion"),
    ("missing authentication", "Falta de autenticacion"),
    ("security feature bypass", "Omision de una funcion de seguridad"),
    ("sql injection", "Inyeccion SQL"),
    ("command injection", "Inyeccion de comandos"),
    ("os command", "Inyeccion de comandos"),
    ("deserialization", "Deserializacion insegura"),
    ("path traversal", "Recorrido de directorios (path traversal)"),
    ("directory traversal", "Recorrido de directorios (path traversal)"),
    ("file upload", "Carga arbitraria de archivos"),
    ("server-side request forgery", "SSRF (peticiones forzadas desde el servidor)"),
    ("cross-site scripting", "Cross-site scripting (XSS)"),
    ("information disclosure", "Divulgacion de informacion"),
    ("denial of service", "Denegacion de servicio"),
    ("spoofing", "Suplantacion (spoofing)"),
    ("use-after-free", "Corrupcion de memoria (use-after-free)"),
    ("use after free", "Corrupcion de memoria (use-after-free)"),
    ("type confusion", "Confusion de tipos (corrupcion de memoria)"),
    ("out of bounds", "Corrupcion de memoria (fuera de limites)"),
    ("integer overflow", "Desbordamiento de entero"),
    ("race condition", "Condicion de carrera"),
    ("inappropriate implementation", "Implementacion insegura"),
    ("insufficient policy enforcement", "Control de politicas insuficiente"),
    ("insufficient validation", "Validacion insuficiente de datos"),
    ("improper input validation", "Validacion insuficiente de datos"),
    ("incorrect authorization", "Autorizacion incorrecta"),
    ("improper authorization", "Autorizacion incorrecta"),
    ("improper access control", "Control de acceso incorrecto"),
    ("out-of-bounds", "Corrupcion de memoria (fuera de limites)"),
    ("buffer overflow", "Desbordamiento de buffer"),
    ("memory corruption", "Corrupcion de memoria"),
    ("hard-coded", "Credenciales embebidas"),
    ("hardcoded", "Credenciales embebidas"),
]


def tipo_es(texto):
    t = (texto or "").lower()
    return next((es for en, es in TIPOS if en in t), "")


def explotabilidad(vector):
    """Traduce el vector CVSS a lenguaje de administrador."""
    v = vector or ""
    partes = []
    if "AV:N" in v:
        partes.append("por red / remoto")
    elif "AV:A" in v:
        partes.append("desde la red local")
    elif "AV:L" in v:
        partes.append("con acceso local al equipo")
    elif "AV:P" in v:
        partes.append("con acceso fisico")
    if "PR:N" in v:
        partes.append("sin credenciales")
    elif "PR:L" in v:
        partes.append("con un usuario sin privilegios")
    elif "PR:H" in v:
        partes.append("requiere usuario administrador")
    if "UI:N" in v:
        partes.append("sin interaccion del usuario")
    elif "UI:R" in v or "UI:P" in v or "UI:A" in v:
        partes.append("requiere que el usuario abra/haga algo")
    return ", ".join(partes)


SEV_ES = {"CRITICAL": "CRITICA", "HIGH": "ALTA", "MEDIUM": "MEDIA", "LOW": "BAJA"}


def afectados(info, m):
    if m.get("productos_ms"):
        return m["productos_ms"]
    out = []
    cna = (info.get("cveorg") or {}).get("containers", {}).get("cna", {})
    for a in cna.get("affected", []) or []:
        prod = f"{a.get('vendor', '')} {a.get('product', '')}".strip()
        if prod and prod.lower() not in ("n/a n/a", "n/a"):
            out.append(prod)
    if not out and info.get("kev"):
        out.append(f"{info['kev'].get('vendorProject', '')} {info['kev'].get('product', '')}".strip())
    return list(dict.fromkeys(out))


def titulo_producto(info, m):
    kev = info.get("kev")
    if kev:
        return f"{kev.get('vendorProject', '')} {kev.get('product', '')}".strip()
    prods = afectados(info, m)
    return prods[0] if prods else ""


def build_message(cid, fuentes, info, m):
    kev = info.get("kev")
    nvd = info.get("nvd")
    score, sev, ver, vector = cvss_info(nvd)
    if not score:
        score, sev, ver, vector = cveorg_cvss(info.get("cveorg"))
    desc = (kev or {}).get("shortDescription") or en_desc(nvd) or cna_desc(info.get("cveorg"))
    nombre = (kev or {}).get("vulnerabilityName") or ""
    tipo = tipo_es(f"{nombre} {desc}")
    prod = titulo_producto(info, m)

    if kev:
        cab = "🔴 <b>VULNERABILIDAD EXPLOTADA ACTIVAMENTE</b>"
    else:
        cab = f"🟠 <b>NUEVA VULNERABILIDAD CRITICA (CVSS {score})</b>"
    lines = [cab, "", f"<b>{esc(cid)}</b>" + (f" - {esc(prod)}" if prod else "")]
    if tipo:
        lines.append(f"<b>Tipo:</b> {esc(tipo)}")
    if nombre:
        lines.append(f"<b>Nombre:</b> {esc(nombre)}")
    lines.append(f"<b>Que es:</b> {esc(cut(desc, 300))}")

    prods = afectados(info, m)
    if prods:
        extra = f" (+{len(prods) - 4} mas)" if len(prods) > 4 else ""
        lines.append(f"<b>Afecta:</b> {esc(', '.join(prods[:4]))}{esc(extra)}")

    if score:
        lines.append(f"<b>Gravedad:</b> CVSS {ver} = <b>{score}</b> {esc(SEV_ES.get(sev.upper(), sev))}")
    expl = explotabilidad(vector)
    if expl:
        lines.append(f"<b>Como se explota:</b> {esc(expl)}")
    if kev:
        rw = (kev.get("knownRansomwareCampaignUse") or "").lower()
        rw_es = "SI, usada por ransomware" if rw == "known" else "no confirmado"
        lines.append(f"<b>Explotacion real:</b> SI (CISA KEV, agregada {esc(kev.get('dateAdded'))}) | "
                     f"Ransomware: {esc(rw_es)}")
        prioridad = (f"⚠️ <b>Prioridad: URGENTE</b> - parchar de inmediato. "
                     f"CISA fija como fecha limite {esc(kev.get('dueDate'))}.")
    else:
        prioridad = "⚠️ <b>Prioridad: ALTA</b> - parchar en el proximo ciclo (maximo 7 dias)."
    lines.append(f"<b>Validada en {len(fuentes)} fuentes:</b> {esc(', '.join(fuentes))}")
    lines.append("")

    if m["estado"] == "SIN_ACCION":
        prioridad = "ℹ️ <b>Prioridad: INFORMATIVA</b> - no hay nada que instalar."
    else:
        tl, _ = trend_lines(cid)
        if tl:
            lines += tl + [""]
    lines.insert(lines.index("", 3), prioridad)
    lines += patch_lines(cid, m)
    lines.append("")
    lines.append(f"Detalle: https://www.cve.org/CVERecord?id={esc(cid)}")
    return fit("\n".join(lines))


def score_of(info):
    s = cvss_info(info.get("nvd"))
    return s if s[0] else cveorg_cvss(info.get("cveorg"))


def merge_mitigations(ms):
    """Combina la mitigacion de varias CVE del mismo producto."""
    base = {"estado": ms[0]["estado"], "fabricante": ms[0]["fabricante"], "kbs": [], "versiones": [],
            "enlaces": [], "workaround": [], "productos_ms": []}
    kbs = {}
    for m in ms:
        for kb in m["kbs"]:
            e = kbs.setdefault(kb["kb"], dict(kb, productos=list(kb["productos"])))
            e["productos"] += [p for p in kb["productos"] if p not in e["productos"]]
        for k in ("versiones", "enlaces", "workaround", "productos_ms"):
            base[k] += [x for x in m.get(k, []) if x not in base[k]]
    base["kbs"] = list(kbs.values())
    return base


def build_group_message(items):
    """Varias CVE (no explotadas) del mismo producto y misma situacion -> 1 mensaje."""
    if len(items) == 1:
        return build_message(*items[0])
    items = sorted(items, key=lambda x: -score_of(x[2])[0])
    cid0, _, info0, m0 = items[0]
    m = merge_mitigations([x[3] for x in items])
    prod = titulo_producto(info0, m0) or "varios productos"
    top, sev, ver, vector = score_of(info0)

    tipos = {}
    for cid, _, info, _ in items:
        t = tipo_es(en_desc(info.get("nvd")) or cna_desc(info.get("cveorg"))) or "Otro"
        tipos[t] = tipos.get(t, 0) + 1
    fuentes = sorted({f for x in items for f in x[1]})

    lines = [f"🟠 <b>NUEVAS VULNERABILIDADES CRITICAS - {esc(prod)} ({len(items)} CVE)</b>", ""]
    lines.append(f"<b>Que paso:</b> el fabricante publico {len(items)} vulnerabilidades con CVSS &gt;= {MIN_CVSS} "
                 f"en {esc(prod)}. No hay explotacion confirmada por CISA (todavia).")
    lines.append("<b>Tipos:</b> " + esc(", ".join(f"{k} ({v})" for k, v in
                                                  sorted(tipos.items(), key=lambda kv: -kv[1]))))
    lines.append(f"<b>Gravedad maxima:</b> CVSS {ver} = <b>{top}</b> {esc(SEV_ES.get(sev.upper(), sev))}")
    expl = explotabilidad(vector)
    if expl:
        lines.append(f"<b>Como se explota (la mas grave):</b> {esc(expl)}")
    prods = afectados(info0, m)
    if prods:
        lines.append(f"<b>Afecta:</b> {esc(', '.join(prods[:6]))}")
    ids = [f"{c} ({score_of(i)[0]})" for c, _, i, _ in items]
    extra = f" ... y {len(ids) - 40} mas" if len(ids) > 40 else ""
    lines.append(f"<b>CVE:</b> {esc(', '.join(ids[:40]))}{esc(extra)}")
    lines.append(f"<b>Cada una validada en &gt;= {MIN_SOURCES} fuentes</b> ({esc(', '.join(fuentes))})")
    lines.append("")
    if m["estado"] == "SIN_ACCION":
        prioridad = "ℹ️ <b>Prioridad: INFORMATIVA</b> - no hay nada que instalar."
    else:
        prioridad = "⚠️ <b>Prioridad: ALTA</b> - parchar en el proximo ciclo (maximo 7 dias)."
        # Trend: se consultan las 5 mas graves para no saturar el sitio de Trend Micro
        tl, _ = trend_lines(cid0, [x[0] for x in items[1:5]])
        if tl:
            lines += tl + [""]
    lines.insert(lines.index("", 3), prioridad)
    lines += patch_lines(cid0, m)
    return fit("\n".join(lines))


def build_nvd_messages(confirmadas):
    grupos = {}
    for it in confirmadas:
        cid, _, info, m = it
        key = (titulo_producto(info, m).lower() or cid, m["estado"], m["fabricante"])
        grupos.setdefault(key, []).append(it)
    return [build_group_message(g) for g in grupos.values()]


# ================================================================ Vecert Ecuador
# Publicaciones de @VECERTRadar sobre Ecuador. Sin via automatica publica
# estable (ver docstring): se leen de data/vecert-ecuador.json, que Tina
# actualiza. Cada entrada: id (ID de la publicacion en X), fecha,
# institucion, resumen, estado (tal como lo marca Vecert), actor, url.
VECERT_EC_RE = re.compile(
    r"ecuador|\.gob\.ec|guayaquil|quito|registro civil|senescyt|agrocalidad|"
    r"iess|ant\b|agencia nacional de transito|fuerzas armadas|saludsa", re.I)


def vecert_es_ecuador(pub):
    texto = " ".join(str(pub.get(k) or "") for k in
                     ("institucion", "resumen", "titulo", "texto", "url"))
    return bool(VECERT_EC_RE.search(texto))


def vecert_estado_es(estado):
    e = (estado or "").lower()
    if "confirm" in e and "unconfirm" not in e and "no confirm" not in e:
        return "CONFIRMADO por Vecert (bajo investigacion)"
    if "investig" in e:
        return "bajo investigacion, no confirmado"
    return "presunto / NO confirmado en la fuente, sin confirmacion oficial"


def build_vecert_message(pub):
    lines = ["\U0001F6A8 <b>ALERTA VECERT - ECUADOR</b>", "",
             f"<b>{esc(pub.get('institucion') or 'Institucion ecuatoriana')}</b>"]
    if pub.get("fecha"):
        lines.append(f"<b>Fecha de la publicacion:</b> {esc(pub['fecha'])}")
    if pub.get("resumen"):
        lines.append(f"<b>Que se afirma:</b> {esc(cut(pub['resumen'], 500))}")
    if pub.get("actor"):
        lines.append(f"<b>Atribuido a:</b> {esc(pub['actor'])}")
    lines.append(f"<b>Estado segun Vecert:</b> {esc(vecert_estado_es(pub.get('estado')))}")
    lines.append("")
    lines.append("Fuente: Vecert Analyzer (@VECERTRadar en X). "
                 "Verificar con la institucion antes de actuar.")
    if pub.get("url"):
        lines.append(f"Publicacion: {esc(pub['url'])}")
    return fit("\n".join(lines))


def detect_vecert(state):
    """Devuelve (mensajes, ids_nuevos). Deduplica por ID de publicacion."""
    if not os.path.exists(VECERT_FILE):
        return [], []
    with open(VECERT_FILE, encoding="utf-8") as f:
        data = json.load(f)
    pubs = data.get("publicaciones", []) if isinstance(data, dict) else data
    ya = set(state.get("vecert_alerted", []))
    mensajes, nuevos = [], []
    for pub in pubs:
        pid = str(pub.get("id") or "").strip()
        if not pid or pid in ya or not vecert_es_ecuador(pub):
            continue
        mensajes.append(build_vecert_message(pub))
        nuevos.append(pid)
    return mensajes, nuevos


# ================================================================ main
def send_test():
    """Mensaje de prueba para confirmar que el bot puede escribir en el grupo."""
    send_telegram([
        "✅ <b>Alertas de vulnerabilidades - mensaje de prueba</b>\n\n"
        "El bot puede escribir en este grupo.\n"
        "Aqui llegaran:\n"
        "🔴 Vulnerabilidades explotadas activamente (CISA KEV)\n"
        f"🟠 Vulnerabilidades criticas nuevas (CVSS &gt;= {MIN_CVSS})\n"
        "🟢 Avisos cuando sale el parche\n"
        "🛡 Avisos cuando Trend Micro publica la regla IPS\n\n"
        f"Revision cada hora. Hora de la prueba: {now_utc().strftime('%Y-%m-%d %H:%M')} UTC"
    ])
    print("Mensaje de prueba enviado")


def send_sample(n):
    """Prueba: envia las ultimas n vulnerabilidades de CISA KEV con el formato
    completo, sin leer ni guardar state.json."""
    r = get(KEV_URL)
    if r is None or r.status_code != 200:
        sys.exit(f"KEV no disponible ({getattr(r, 'status_code', 'sin respuesta')})")
    kev_index = {v["cveID"]: v for v in r.json().get("vulnerabilities", []) if v.get("cveID")}
    recientes = sorted((v for v in kev_index.values() if matches_kev(v)), key=lambda v: (v.get("dateAdded", ""), v["cveID"]), reverse=True)
    elegidas = [v["cveID"] for v in recientes[:n]]
    print(f"Prueba con las ultimas {len(elegidas)} de CISA KEV (Microsoft/Linux/Apple/Mosyle/Android): {elegidas}")
    mensajes = [f"🧪 <b>PRUEBA</b> - ultimas {len(elegidas)} vulnerabilidades de Microsoft, Linux, "
                f"Apple (macOS/iOS), Mosyle y Android agregadas a CISA KEV "
                f"({now_utc().strftime('%Y-%m-%d %H:%M')} UTC). No se guarda estado."]
    for cid in elegidas:
        fuentes, info = validate(cid, kev_index, {})
        print(f"  {cid}: {len(fuentes)} fuentes -> {fuentes}")
        mensajes.append(build_message(cid, fuentes, info, get_mitigation(cid, info)))
    send_telegram(mensajes)
    print(f"Prueba enviada: {len(mensajes)} mensajes")


def revision_debida(state, now_epoch):
    """True si ya toca revisar: pasaron ~2 horas desde la ultima revision."""
    try:
        last = int(state.get("last_check_epoch") or 0)
    except (TypeError, ValueError):
        last = 0
    return now_epoch - last >= REVISION_MIN_GAP_SEG


def main():
    if not DRY_RUN and (not TOKEN or not CHAT_ID):
        sys.exit("Faltan TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID")
    if os.getenv("SEND_TEST", "") == "1":
        send_test()
        return
    sample = int(os.getenv("SEND_SAMPLE", "0") or 0)
    if sample > 0:
        send_sample(sample)
        return

    state = load_state()
    # Cada ~2 horas; una ejecucion manual (workflow_dispatch) siempre revisa.
    if os.getenv("GITHUB_EVENT_NAME", "") != "workflow_dispatch" and \
            not revision_debida(state, int(time.time())):
        print("Revision omitida: aun no pasan ~2 horas desde la anterior.")
        return
    state["last_check_epoch"] = int(time.time())
    errores = []
    kev_index, nvd_index, cands = {}, {}, []

    try:
        kev_index, c = detect_kev(state)
        cands += c
        print(f"KEV: {len(c)} candidatas")
    except Exception as e:
        errores.append(f"KEV: {e}")
    try:
        nvd_index, c = detect_nvd(state)
        cands += c
        print(f"NVD: {len(c)} candidatas")
    except Exception as e:
        errores.append(f"NVD: {e}")

    alerted = set(state.get("alerted", []))
    pending = state.get("pending", {})            # {cve: primera_vez_iso}
    sin_parche = state.get("sin_parche", {})      # {cve: {desde, fabricante}}
    sin_trend = state.get("sin_regla_trend", {})  # {cve: desde} (solo explotadas)
    ahora = now_utc()
    for cid in cands:
        if cid not in alerted:
            pending.setdefault(cid, ahora.isoformat())

    confirmadas, descartadas, recien = [], [], set()
    for cid, desde in list(pending.items()):
        fuentes, info = validate(cid, kev_index, nvd_index)
        print(f"  {cid}: {len(fuentes)} fuentes -> {fuentes}")
        if len(fuentes) >= MIN_SOURCES:
            m = get_mitigation(cid, info)
            confirmadas.append((cid, fuentes, info, m))
            alerted.add(cid)
            recien.add(cid)
            pending.pop(cid)
            if m["estado"] == "PENDIENTE":
                sin_parche[cid] = {"desde": ahora.isoformat(), "fabricante": m["fabricante"]}
        elif ahora - datetime.fromisoformat(desde) > timedelta(days=PENDING_DAYS):
            descartadas.append(cid)
            pending.pop(cid)

    # Explotadas: un mensaje por CVE. No explotadas: agrupadas por producto.
    kev_items = [x for x in confirmadas if "kev" in x[2]]
    mensajes_kev = [build_message(*x) for x in kev_items]
    mensajes_nvd = build_nvd_messages([x for x in confirmadas if "kev" not in x[2]])
    for cid, _, _, m in kev_items:
        ok, reglas = trend_rules(cid)
        if TREND_LOOKUP and ok and not reglas and m["estado"] != "SIN_ACCION":
            sin_trend[cid] = ahora.isoformat()

    # Re-verificar CVE alertadas sin parche
    parches_nuevos = []
    for cid, d in list(sin_parche.items()):
        if cid in recien:
            continue
        info = gather_info(cid, kev_index, nvd_index)
        m = get_mitigation(cid, info)
        if m["estado"] in ("DISPONIBLE", "SIN_ACCION"):
            etiqueta = " (Microsoft)" if m["fabricante"] == "Microsoft" else ""
            lines = ["🟢 <b>YA HAY PARCHE para una vulnerabilidad alertada antes</b>", "",
                     f"<b>{esc(cid)}</b>{etiqueta}", ""] + patch_lines(cid, m)
            lines.append(f"Detalle: https://www.cve.org/CVERecord?id={esc(cid)}")
            parches_nuevos.append(fit("\n".join(lines)))
            sin_parche.pop(cid)
        elif ahora - datetime.fromisoformat(d["desde"]) > timedelta(days=PATCH_WATCH_DAYS):
            sin_parche.pop(cid)

    # Re-verificar explotadas sin regla de Trend Micro
    reglas_nuevas = []
    for cid, desde in list(sin_trend.items()):
        if cid in recien:
            continue
        ok, reglas = trend_rules(cid)
        if reglas:
            tl, _ = trend_lines(cid)
            lines = ["🛡 <b>TREND MICRO publico proteccion para una vulnerabilidad alertada antes</b>", "",
                     f"<b>{esc(cid)}</b>", ""] + tl
            reglas_nuevas.append(fit("\n".join(lines)))
            sin_trend.pop(cid)
        elif ahora - datetime.fromisoformat(desde) > timedelta(days=PATCH_WATCH_DAYS):
            sin_trend.pop(cid)

    mensajes_vecert, vecert_nuevos = [], []
    try:
        mensajes_vecert, vecert_nuevos = detect_vecert(state)
        print(f"Vecert Ecuador: {len(vecert_nuevos)} publicaciones nuevas")
    except Exception as e:
        errores.append(f"Vecert: {e}")

    mensajes = mensajes_kev + mensajes_nvd + parches_nuevos + reglas_nuevas + mensajes_vecert
    if mensajes:
        send_telegram(mensajes)

    if vecert_nuevos:
        state["vecert_alerted"] = sorted(
            set(state.get("vecert_alerted", [])) | set(vecert_nuevos))[-1000:]
    state["alerted"] = sorted(alerted)[-10000:]
    state["pending"] = pending
    state["sin_parche"] = sin_parche
    state["sin_regla_trend"] = sin_trend
    save_state(state)

    print(f"CVE alertadas: {len(confirmadas)} en {len(mensajes_kev) + len(mensajes_nvd)} mensajes | Pendientes: {len(pending)} | "
          f"Descartadas sin confirmar: {len(descartadas)} | Sin parche en vigilancia: {len(sin_parche)} | "
          f"Parches nuevos avisados: {len(parches_nuevos)} | Reglas Trend nuevas: {len(reglas_nuevas)} | "
          f"Vecert Ecuador nuevas: {len(vecert_nuevos)}")
    for e in errores:
        print("ERROR", e, file=sys.stderr)
    if len(errores) >= 3:
        sys.exit(1)


if __name__ == "__main__":
    main()
