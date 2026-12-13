# Alertas de Vulnerabilidades a Telegram (validadas + mitigacion)

Automatizacion en GitHub Actions que detecta vulnerabilidades nuevas, las **valida contra 2 o mas fuentes oficiales**, y envia a Telegram la **alerta junto con su mitigacion**. Si el parche aun no existe, lo marca como **PENDIENTE** (en Microsoft: *"Microsoft aun no lanza parche"*) y vuelve a avisar cuando se publique.

Mismo esquema que el proyecto *Alertas 365* (`luis17871/alertas-m365-telegram`): Python + GitHub Actions + `state.json` + bot de Telegram.

---

## 1. Requerimientos definidos

1. Alertar vulnerabilidades nuevas desde fuentes confiables.
2. Validar cada vulnerabilidad con **2 o mas fuentes** para confirmar que es real.
3. Mostrar la **alerta y la mitigacion**.
4. Si no hay mitigacion/parche: marcar **PENDIENTE** o *"Microsoft aun no lanza parche"*.
5. Mensajes entendibles para administradores de sistemas, con **"Como parcharlo"** al final.
6. Proteccion de **Trend Micro Vision One**: Deep Security (servidores) y Apex One (estaciones).

---

## 2. Estructura del repositorio

```
alertas-vulnerabilidades/
├── check_vulns.py                              # Script principal
├── state.json                                  # Estado (se crea/actualiza solo)
├── README.md                                   # Este documento
├── tests/test_flujos.py                        # Pruebas con datos simulados
└── .github/workflows/vuln-telegram-alerts.yml  # Workflow (cada hora)
```

---

## 3. Flujo general

```
 DETECCION            VALIDACION (>=2 fuentes)      MITIGACION                 TELEGRAM
 ----------           -------------------------     ----------------------     ----------------
 CISA KEV  ─┐         CVE.org   (PUBLISHED)          Microsoft -> MSRC (KB)     🔴 Explotadas
            ├─> CVE ─> NVD      (no Rejected)    ─>  Otros -> Patch/Advisory ─> 🟠 Criticas nuevas
 NIST NVD  ─┘         CISA KEV                       Workarounds               🟢 Ya hay parche
                      ENISA EUVD                     Sin parche -> PENDIENTE
                      GitHub Advisory
```

### 3.1 Deteccion (candidatas)

| Fuente | Que aporta | Endpoint |
|---|---|---|
| CISA KEV | Vulnerabilidades con **explotacion activa confirmada** | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` |
| NIST NVD API 2.0 | CVE **modificadas** desde la ultima ejecucion, publicadas hace <= `NVD_MAX_AGE_DAYS` (30) dias y con **CVSS >= 9.0**. Usar la fecha de modificacion captura las CVE que NVD puntua dias despues de publicarlas | `https://services.nvd.nist.gov/rest/json/cves/2.0` |

Filtro de plataformas: **solo lo que se maneja**. Se decide por fabricante/producto (CISA KEV `vendorProject`/`product` y CPE de NVD), no por el texto de la descripcion, para no alertar productos de terceros que solo corren en esas plataformas (ej. *FortiClient for Windows*, *Cisco IOS*).

| Plataforma | Que entra |
|---|---|
| Microsoft | Todo fabricante `microsoft`: Windows, Windows Server, Office, Exchange, SharePoint, Edge, Visual Studio, .NET, SQL Server, Azure, Teams... |
| Linux | Linux kernel, Red Hat Enterprise Linux, Ubuntu, Debian, SUSE Linux Enterprise, Rocky, Alma, CentOS, Oracle Linux |
| Apple | Todo fabricante `apple`: macOS, iOS, iPadOS, Safari/WebKit |
| Mosyle | MDM de Apple (fabricante o producto `mosyle`) |
| Android | Fabricante `android` o producto Android (Google) |

Si NVD aun no tiene CPE de una CVE, se usa la descripcion con patrones estrictos (ej. `Microsoft`, `Windows Server`, `Linux kernel`, `macOS`, `iOS` sin `Cisco IOS`, `Android`).

### 3.2 Validacion cruzada

Cada candidata se consulta en 5 fuentes:

| # | Fuente | Criterio de confirmacion | Endpoint |
|---|---|---|---|
| 1 | CVE.org (CVE Program / MITRE) | Registro en estado `PUBLISHED` | `https://cveawg.mitre.org/api/cve/{CVE}` |
| 2 | NIST NVD | Existe y no esta `Rejected` | `.../cves/2.0?cveId={CVE}` |
| 3 | CISA KEV | Aparece en el catalogo | (feed KEV) |
| 4 | ENISA EUVD (UE) | Registro con la CVE como alias exacto | `https://euvdservices.enisa.europa.eu/api/search?text={CVE}` |
| 5 | GitHub Advisory Database | Existe advisory | `https://api.github.com/advisories?cve_id={CVE}` |

- Se alerta solo si esta confirmada en **>= `MIN_SOURCES`** fuentes (default **2**).
- Si no alcanza: queda **pendiente** y se re-valida en cada ejecucion durante `PENDING_DAYS` (default **7**). Pasado ese plazo se descarta sin alertar.
- Nota: NVD, EUVD y GitHub se alimentan de CVE.org (no son 100% independientes). La confirmacion de **explotacion real** la da CISA KEV. Para ser mas estricto: `MIN_SOURCES=3`.

### 3.3 Mitigacion

| Fabricante | Fuente de parche | Si hay parche | Si NO hay parche |
|---|---|---|---|
| **Microsoft** (KEV vendor, assigner `microsoft` en CVE.org o CPE de Microsoft) | MSRC Security Update Guide API: `https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?$filter=cveNumber eq '{CVE}'` | `🛠 PARCHE DISPONIBLE` + KB, producto y enlace | `⏳ PENDIENTE - Microsoft aun no lanza parche` |
| **Otros** | Referencias con tag `Patch` / `Vendor Advisory` (NVD y CVE.org) y seccion `solutions` del registro CVE | `🛠 PARCHE DISPONIBLE` + enlaces | `⏳ PENDIENTE - el fabricante aun no publica parche` |

Medidas temporales (workaround) que se agregan cuando existen:
- Seccion `workarounds` del registro CVE (CNA).
- Referencias con tag `Mitigation` (NVD / CVE.org).
- Accion requerida por CISA (`requiredAction` de KEV).

Si no hay parche ni workaround: *"Sin workaround publicado aun. Se avisara cuando salga el parche."*

Casos especiales de Microsoft:
- KB agrupados (un KB con todos los productos que corrige, build corregido y si pide reinicio).
- Productos sin KB (Microsoft 365 Apps / Click-to-Run) se listan aparte.
- Servicios en la nube con `customerActionRequired = false`: **"No requiere accion"**.

Otros fabricantes: version corregida tomada del registro CVE (`affected.versions.lessThan`) -> *"actualizar a X o superior"*.

### 3.3.1 Proteccion Trend Micro Vision One

Por cada CVE se consulta la Threat Encyclopedia de Trend Micro (`https://www.trendmicro.com/vinfo/us/threat-encyclopedia/search/{CVE}`) y se leen las publicaciones **Deep Security Rule Update (DSRU)** para obtener la **regla IPS** (Deep Packet Inspection) que cubre la CVE.

- **Servidores - Deep Security / Server & Workload Protection:** regla IPS, Recommendation Scan, modo *Prevent* (parche virtual).
- **Estaciones - Apex One / Endpoint Security:** patron de Vulnerability Protection, verificar la misma regla en la politica (solo si aplica a equipos de usuario).
- **Vision One > Cyber Risk Exposure Management > Vulnerabilidades:** buscar la CVE para ver los equipos afectados.
- Si Trend aun no publica regla, se indica y las **explotadas** (KEV) se vigilan: cuando sale la regla se envia **🛡 TREND MICRO publico proteccion...**.
- La consulta es a la pagina publica (no hay API publica); si Trend cambia el formato, el mensaje dice *"No se pudo consultar Trend Micro"* y el resto sigue funcionando. Desactivar con `TREND_LOOKUP=0`.

### 3.4 Vigilancia de parches pendientes

- Las CVE alertadas como **PENDIENTE** se guardan en `state.json` (`sin_parche`).
- En cada ejecucion se re-consulta MSRC / NVD / CVE.org.
- Cuando aparece el parche se envia: **🟢 Ya hay parche para vulnerabilidades alertadas antes**.
- Se vigilan durante `PATCH_WATCH_DAYS` (default **45** dias).

---

## 4. Formato de los mensajes en Telegram

Pensado para administradores de sistemas. Orden fijo en cada mensaje:

1. **Encabezado**: 🔴 explotada activamente (CISA KEV) o 🟠 critica nueva.
2. **Que es**: tipo (en espanol), descripcion, productos afectados, gravedad CVSS, **como se explota** (remoto / sin credenciales / sin interaccion), explotacion real y ransomware, fuentes que la validan y **prioridad** (URGENTE con fecha limite CISA, o ALTA = maximo 7 dias).
3. **🛡 Proteccion Trend Micro Vision One**: regla IPS, pasos para Deep Security (servidores) y Apex One (estaciones), y donde ver los equipos afectados en Vision One.
4. **🔧 COMO PARCHARLO** (al final): estado (DISPONIBLE / PENDIENTE / no requiere accion), KB o version corregida, pasos, boletin y medidas temporales.

- Explotadas (KEV): **un mensaje por CVE**.
- Criticas no explotadas: **agrupadas por producto** (ej. "Google Chrome (98 CVE)" en un solo mensaje con la version a la que hay que actualizar).
- Avisos posteriores: **🟢 YA HAY PARCHE...** y **🛡 TREND MICRO publico proteccion...**.

Ejemplo real generado en la simulacion (sin formato HTML):
```
🔴 VULNERABILIDAD EXPLOTADA ACTIVAMENTE

CVE-2026-105519 - Microsoft Windows
Nombre: Microsoft Windows Improper Resolution of Path Equivalence Vulnerability
Que es: Microsoft Windows Internet Information Services (IIS) contains an improper resolution of path equivalence vulnerability that allows an unauthenticated attacker to execute code over a network. Successful exploitation requires an affected application to use ASP.NET Forms authentication and configur...
Afecta: Microsoft Visual Studio 2026 version 18.13, Microsoft Visual Studio 2026 version 18.11, Microsoft Visual Studio 2022 version 17.14, Microsoft Visual Studio 2017 version 15.9 (+27 mas)
Gravedad: CVSS 3.1 = 8.1 ALTA
Como se explota: por red / remoto, sin credenciales, sin interaccion del usuario
Explotacion real: SI (CISA KEV, agregada 2026-12-10) | Ransomware: no confirmado
Validada en 5 fuentes: CVE.org, NVD, CISA KEV, ENISA EUVD, GitHub Advisory
⚠️ Prioridad: URGENTE - parchar de inmediato. CISA fija como fecha limite 2026-12-13.

🛡 Proteccion Trend Micro Vision One
• Regla IPS 1012872 - Microsoft Internet Information Services Remote Code Execution Vulnerability (CVE-2026-105519)
  Publicada en Deep Security Rule Update 26-095 (December 11, 2026): https://www.trendmicro.com/vinfo/us/threat-encyclopedia/vulnerability/9457/26095-december-11-2026
• Servidores (Deep Security / Server & Workload Protection): ejecutar Recommendation Scan, confirmar que la regla 1012872 quede asignada en la politica y en modo Prevent (parche virtual mientras se aplica el parche real).
• Estaciones (Apex One / Endpoint Security): actualizar el patron de Vulnerability Protection y verificar en la politica que la regla 1012872 este disponible y en modo Prevenir (solo si la regla aplica a equipos de usuario).
• Equipos afectados: Vision One > Cyber Risk Exposure Management > Vulnerabilidades, buscar CVE-2026-105519.
• Consulta: https://www.trendmicro.com/vinfo/us/threat-encyclopedia/search/CVE-2026-105519

🔧 COMO PARCHARLO
🟢 Estado: PARCHE DISPONIBLE
1. Desplegar las actualizaciones (WSUS / Intune / SCCM / Windows Update):
   • Release Notes - Microsoft Visual Studio 2026 version 18.13, Microsoft Visual Studio 2026 version 18.11 (+3) | build 18.13.1
     https://learn.microsoft.com/en-us/visualstudio/releases/2026/release-notes
   • KB5143580 - Windows Server 2025, Windows Server 2025 (Server Core installation) | build 10.0.26100.34034
   • KB5143588 - Windows Server 2025, Windows Server 2025 (Server Core installation) | build 10.0.26100.33922
   • KB5143584 - Windows Server 2022 (Server Core installation), Windows Server 2022 | build 10.0.20348.6019
   • KB5143581 - Windows Server 2016 (Server Core installation), Windows Server 2016 (+2) | build 10.0.14393.9784
   • KB5143582 - Windows Server 2019 (Server Core installation), Windows Server 2019 (+2) | build 10.0.17763.9625
   • ... y 4 KB mas (ver MSRC)
   (cada KB: https://support.microsoft.com/help/<numero>)
2. Programar reinicio: algunas actualizaciones lo requieren.
3. Verificar en el inventario / Vision One que la version instalada sea igual o mayor al build corregido.
Boletin / descarga:
   • https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519
Medidas temporales (workaround):
   • CISA: Apply mitigations in accordance with vendor instructions, ensuring compliance with CISA’s BOD 26-04 Prioritizing Security Updates Based on Risk (see URL in Notes) guidance and CISA’s “Forensics Triage Requirements” (s...

Detalle: https://www.cve.org/CVERecord?id=CVE-2026-105519
```

---

## 5. Instalacion

Configuracion elegida: **mismo bot de Alertas 365, grupo nuevo** solo para vulnerabilidades.

### 5.1 Telegram: grupo nuevo y su ID

1. En Telegram crear el grupo (ej. *Alertas Vulnerabilidades*) y agregar al equipo de administradores.
2. Agregar el **bot de Alertas 365** como miembro (Agregar miembros > buscar el @usuario del bot).
3. En el grupo escribir: `/start@UsuarioDelBot` (el bot solo "ve" comandos dirigidos a el).
4. Obtener el ID del grupo. En PowerShell, reemplazando `TOKEN` por el token del bot:
   ```powershell
   (Invoke-RestMethod "https://api.telegram.org/botTOKEN/getUpdates").result.message.chat | Select-Object id, title -Unique
   ```
   - El ID del grupo es **negativo** (ej. `-1001234567890`); copiarlo completo con el signo.
   - Si sale vacio: escribir otra vez `/start@UsuarioDelBot` en el grupo y repetir.
   - Si el bot de Alertas 365 usa *webhook*, `getUpdates` no devuelve nada; en ese caso ver el ID en Telegram Web (la URL del grupo muestra `#-100...`).
   - Si el grupo pasa a *supergrupo* (al activar historial, temas o admins), el ID cambia; el script lo avisa con el ID nuevo en el error.

### 5.2 GitHub

1. Crear el repositorio `alertas-vulnerabilidades` (privado recomendado) y subir:
   - `check_vulns.py`, `README.md`, `.gitignore`, `tests/`
   - `.github/workflows/vuln-telegram-alerts.yml`
   - **No** subir `state.json` de pruebas: lo crea la primera ejecucion.
2. En **Settings > Secrets and variables > Actions** crear:

| Secret | Obligatorio | Descripcion |
|---|---|---|
| `TELEGRAM_BOT_TOKEN` | Si | Token del bot de Alertas 365 (el mismo) |
| `TELEGRAM_VULN_CHAT_ID` | Si | ID del grupo nuevo (negativo). Tiene prioridad sobre `TELEGRAM_CHAT_ID` |
| `TELEGRAM_CHAT_ID` | No | Solo si no se define el anterior |
| `NVD_API_KEY` | Recomendado | Gratis en https://nvd.nist.gov/developers/request-an-api-key (sin ella la ejecucion es lenta) |

3. **Settings > Actions > General > Workflow permissions**: *Read and write* (para guardar `state.json`).

### 5.3 Puesta en marcha

1. **Prueba:** Actions > *Alertas de vulnerabilidades* > Run workflow > marcar **"Solo enviar un mensaje de prueba al grupo"**. Debe llegar el mensaje ✅ al grupo. (No guarda estado.)
   - **Prueba con datos reales:** Run workflow > campo **"ultimas"** = `10`. Envia las ultimas 10 vulnerabilidades de Microsoft, Linux, Apple, Mosyle y Android agregadas a CISA KEV con el formato completo (sin guardar estado).
2. **Primera ejecucion real:** Run workflow sin marcar la casilla.
   - Solo avisa lo agregado a CISA KEV en los ultimos 3 dias y lo publicado en NVD en las ultimas 24 h (evita inundar el grupo).
3. Desde ahi corre sola cada hora (minuto 7).

---

## 6. Variables de configuracion

| Variable | Default | Descripcion |
|---|---|---|
| `MIN_CVSS` | `9.0` | Puntaje minimo para CVE nuevas de NVD |
| `MIN_SOURCES` | `2` | Fuentes minimas para confirmar una CVE |
| `PENDING_DAYS` | `7` | Dias que se re-valida una CVE no confirmada |
| `PATCH_WATCH_DAYS` | `45` | Dias que se vigila una CVE sin parche |
| `NVD_MAX_AGE_DAYS` | `30` | Antiguedad maxima de una CVE de NVD para alertarla |
| `TREND_LOOKUP` | `1` | `0` = no consultar reglas de Trend Micro |
| `SEND_SAMPLE` | `0` | `N` = prueba: envia las ultimas N de CISA KEV y no guarda estado (input `ultimas` del workflow) |
| `DRY_RUN` | — | `1` = imprime en consola, no envia a Telegram |

Prueba local:
```bash
pip install requests
DRY_RUN=1 python check_vulns.py
```

---

## 7. Workflow

- Programacion: cada hora en el minuto 7 (`7 * * * *`) + ejecucion manual (`workflow_dispatch`).
- Guarda `state.json` con commit `[skip ci]`; hace `git pull --no-rebase` antes del `push` (sin rebase ni push forzado).
- `concurrency` evita ejecuciones simultaneas.

## 8. Estado (`state.json`)

| Clave | Contenido |
|---|---|
| `kev_seen` | CVE del catalogo KEV ya revisadas |
| `nvd_last_check` | Fecha/hora de la ultima consulta a NVD |
| `pending` | CVE detectadas aun sin 2 fuentes `{cve: fecha}` |
| `alerted` | CVE ya enviadas (ultimas 10.000) |
| `sin_parche` | CVE alertadas sin parche en vigilancia `{cve: {desde, fabricante}}` |
| `sin_regla_trend` | CVE explotadas sin regla IPS de Trend Micro en vigilancia `{cve: desde}` |

---

## 9. Pruebas realizadas

**Contra las APIs reales (2026-12-13, `DRY_RUN=1`):**

| Prueba | Resultado |
|---|---|
| CVE.org, NVD, CISA KEV, GitHub Advisory, MSRC | Responden OK |
| ENISA EUVD | El endpoint original (`/api/vulnerability`) daba 404; corregido a `/api/search` |
| Primera ejecucion normal (KEV 3 dias, NVD 24 h) | Sin errores; 0 alertas (no hubo novedades de las tecnologias filtradas) |
| Ventana ampliada (KEV 21 dias, NVD 5 dias) | 181 CVE validadas -> 67 mensajes; ninguno pasa el limite de Telegram |
| Trend Micro | Reglas IPS reales encontradas: 1012872 (IIS, CVE-2026-105519), 1012859 (Exchange, CVE-2026-145693); 3 de 8 explotadas con regla |
| Microsoft con KB | KB agrupados con build corregido |
| Microsoft sin KB (Exchange CVE-2026-145693) | `PENDIENTE - Microsoft aun no lanza parche` + regla Trend como parche virtual |
| Microsoft nube (CVE-2024-38206) | `No requiere accion` |

**Con datos simulados (`tests/test_flujos.py`):**

| Caso | Resultado |
|---|---|
| CVE con 1 sola fuente | Queda en `pending`, no se envia |
| Explotada sin parche ni regla | PENDIENTE + vigilancia en `sin_parche` y `sin_regla_trend` |
| Ejecucion sin cambios | No envia nada |
| Sale el parche y la regla de Trend | Mensajes 🟢 y 🛡; se retiran de vigilancia |

```bash
python tests/test_flujos.py
```

**Pendiente:** configurar Telegram y la primera ejecucion en GitHub Actions.

## 10. Limitaciones

- La API de MSRC es publica pero puede cambiar sin aviso; si falla, se usan las referencias `Patch` de NVD/CVE.org como respaldo.
- NVD puede tardar dias en enriquecer CVE (CVSS, CPE, tags); por eso la deteccion de NVD depende del puntaje y la vigilancia de parche re-consulta en cada ejecucion.
- El filtro es por fabricante/producto: un producto de otro fabricante que corra en estas plataformas (ej. Chrome, Fortinet) no se alerta.
- Trend Micro no tiene API publica de reglas: se lee la Threat Encyclopedia; si cambia el formato, la seccion indica que no se pudo consultar.
- En Apex One no todas las reglas IPS de Deep Security estan disponibles (muchas son reglas de servidor); por eso el mensaje pide verificarla en la politica.
- Sin `NVD_API_KEY` la ejecucion es lenta (NVD obliga a esperar 6 s entre consultas).
