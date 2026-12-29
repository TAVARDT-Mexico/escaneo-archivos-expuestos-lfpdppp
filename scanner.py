#!/usr/bin/env python3
import json
import re
import sys
import urllib.request
from urllib.parse import urlparse

TOOL_URL = "https://tools.tavardt.com/mx/escaneo-archivos-expuestos/"
PORTAL_URL = "https://ag.tavardt.com/mx/"
STR = {
    "usage": "Uso: python scanner.py <URL> [--json] [--markdown] [--strict]",
    "title": "TAVARDT: Escáner de Archivos Expuestos & {norm_short}",
    "target": "Objetivo",
    "score": "Puntuación",
    "grade": "Nota",
    "status": "Estado",
    "ok": "SEGURO (>= 80)",
    "fail": "CRÍTICO: EXPOSICIÓN DE CREDENCIALES (< 80)",
    "routes_lbl": "Rutas Inspeccionadas",
    "exposed_lbl": "Exposiciones Confirmadas",
    "rec_ok": "Ninguna exposición pública detectada en las rutas monitorizadas.",
    "rec_fail": "Elimine de inmediato los archivos expuestos, rote las credenciales y bloquee el acceso mediante servidor web o WAF.",
    "web_lbl": "Verificación completa online",
    "support_lbl": "Soporte corporativo y respuesta a incidentes",
    "md_title": "Auditoría de Archivos Expuestos & {norm_short}",
    "col_path": "Ruta",
    "col_sev": "Severidad",
    "col_detail": "Descripción",
    "gen_by": "Generado por",
    "act_target": "URL base de producción o staging para inspeccionar",
    "act_strict": "Fallar el workflow si se detecta cualquier archivo sensible expuesto",
    "act_fmt": "Formato de salida: scorecard, markdown o json",
    "act_rep": "Informe generado por la auditoría",
    "r_h1": "Auditor de Archivos Expuestos & {norm_short}",
    "r_s1": "1. Rutas Críticas y Filtrado Anti-Falsos-Positivos",
    "r_s1_p": "A diferencia de escáneres básicos que solo validan HTTP 200, este auditor comprueba firmas de contenido (`.env`, `.git/HEAD`, `.sql`, `.json`, `.aws/credentials`) y descarta páginas HTML soft-404.",
    "r_s2": "2. Uso Rápido (CLI Sin Dependencias)",
    "r_s3": "3. Automatización en GitHub Actions (CI/CD)",
    "r_s4": "4. Pruebas Automatizadas",
    "r_s5": "5. Preguntas Frecuentes (FAQ Legal y Técnico)",
    "r_links": "Enlaces Útiles",
    "r_l_tool": "Escáner Web Gratuito",
    "r_l_portal": "Portal Corporativo",
    "r_l_contact": "Contacto Técnico",
    "r_lic": "Licencia",
    "r_lic_p": "Distribuido bajo la Licencia MIT. Consulte [LICENSE](LICENSE).",
    "badge_lbl": "Diagnóstico Web",
    "badge_url": "Diagn%C3%B3stico%20Web",
    "placeholder": "https://su-sitio.es",
    "sev_crit": "CRÍTICO",
    "sev_high": "ALTO",
    "sev_med": "MEDIO",
    "paths": {
        "/.env": "Variables de entorno y secretos de API",
        "/.env.local": "Variables de entorno locales",
        "/.env.production": "Secretos de entorno de producción",
        "/.git/HEAD": "Metadatos HEAD del repositorio Git",
        "/.git/config": "Configuración y remotos del repositorio Git",
        "/backup.sql": "Volcado SQL de base de datos",
        "/dump.sql": "Archivo de exportación de base de datos",
        "/database.sql": "Volcado bruto de esquema SQL",
        "/docker-compose.yml": "Configuración de orquestación de contenedores",
        "/phpinfo.php": "Exposición de información del entorno PHP",
        "/config.json": "Archivo de configuración de la aplicación",
        "/.aws/credentials": "Claves de acceso de proveedor cloud"
    }
}
SENSITIVE_PATHS = [
    {
        "path": "/.env",
        "severity": "CRÍTICO",
        "weight": 30,
        "kind": "env",
        "description": "Variables de entorno y secretos de API"
    },
    {
        "path": "/.env.local",
        "severity": "CRÍTICO",
        "weight": 30,
        "kind": "env",
        "description": "Variables de entorno locales"
    },
    {
        "path": "/.env.production",
        "severity": "CRÍTICO",
        "weight": 30,
        "kind": "env",
        "description": "Secretos de entorno de producción"
    },
    {
        "path": "/.git/HEAD",
        "severity": "CRÍTICO",
        "weight": 30,
        "kind": "git_head",
        "description": "Metadatos HEAD del repositorio Git"
    },
    {
        "path": "/.git/config",
        "severity": "CRÍTICO",
        "weight": 25,
        "kind": "git_cfg",
        "description": "Configuración y remotos del repositorio Git"
    },
    {
        "path": "/backup.sql",
        "severity": "CRÍTICO",
        "weight": 30,
        "kind": "sql",
        "description": "Volcado SQL de base de datos"
    },
    {
        "path": "/dump.sql",
        "severity": "CRÍTICO",
        "weight": 30,
        "kind": "sql",
        "description": "Archivo de exportación de base de datos"
    },
    {
        "path": "/database.sql",
        "severity": "CRÍTICO",
        "weight": 30,
        "kind": "sql",
        "description": "Volcado bruto de esquema SQL"
    },
    {
        "path": "/docker-compose.yml",
        "severity": "ALTO",
        "weight": 20,
        "kind": "yaml",
        "description": "Configuración de orquestación de contenedores"
    },
    {
        "path": "/phpinfo.php",
        "severity": "MEDIO",
        "weight": 15,
        "kind": "phpinfo",
        "description": "Exposición de información del entorno PHP"
    },
    {
        "path": "/config.json",
        "severity": "ALTO",
        "weight": 20,
        "kind": "json",
        "description": "Archivo de configuración de la aplicación"
    },
    {
        "path": "/.aws/credentials",
        "severity": "CRÍTICO",
        "weight": 35,
        "kind": "aws",
        "description": "Claves de acceso de proveedor cloud"
    }
]


def grade_from_score(score):
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 50:
        return "C"
    if score >= 30:
        return "D"
    return "F"


def is_html_soft_404(body, content_type):
    ct = (content_type or "").lower()
    head = (body or "")[:500].lstrip().lower()
    if "text/html" in ct:
        return True
    if head.startswith("<!doctype html") or head.startswith("<html"):
        return True
    return False


def matches_signature(kind, body, content_type=""):
    text = body or ""
    if kind == "phpinfo":
        return "php version" in text.lower() or "phpinfo()" in text.lower()
    if is_html_soft_404(text, content_type):
        return False
    if kind == "env":
        return bool(re.search(r"^[A-Z0-9_]{2,}\s*=\s*.+", text, re.M))
    if kind == "git_head":
        return text.lstrip().startswith("ref:") or bool(re.match(r"^[0-9a-f]{40}\s*$", text.strip()))
    if kind == "git_cfg":
        return "[core]" in text or "[remote " in text
    if kind == "sql":
        return bool(re.search(r"\b(CREATE TABLE|INSERT INTO|DROP TABLE|LOCK TABLES)\b", text, re.I))
    if kind == "yaml":
        return "services:" in text or "version:" in text
    if kind == "json":
        try:
            parsed = json.loads(text)
            return isinstance(parsed, (dict, list))
        except Exception:
            return False
    if kind == "aws":
        return "aws_access_key_id" in text.lower() or "[default]" in text
    return False


def build_report(target, detected):
    penalty = sum(d["weight"] for d in detected)
    score = max(0, 100 - penalty)
    compliant = len(detected) == 0
    return {
        "target": target,
        "score": score,
        "grade": grade_from_score(score),
        "compliant": compliant,
        "status": STR["ok"] if compliant else STR["fail"],
        "inspected_routes": len(SENSITIVE_PATHS),
        "exposed_count": len(detected),
        "exposed_files": detected,
        "recommendation": STR["rec_ok"] if compliant else STR["rec_fail"],
    }


def scan_target(target_url, timeout=4):
    base = target_url.strip()
    if not urlparse(base).scheme:
        base = "https://" + base
    base = base.rstrip("/")

    detected = []
    for item in SENSITIVE_PATHS:
        url = base + item["path"]
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "TAVARDT-ExposedFiles-Audit/2.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.getcode() == 200:
                    ct = resp.headers.get("Content-Type", "")
                    body = resp.read(65536).decode("utf-8", errors="ignore")
                    if matches_signature(item["kind"], body, ct):
                        detected.append({
                            "path": item["path"],
                            "url": url,
                            "status_code": 200,
                            "severity": item["severity"],
                            "weight": item["weight"],
                            "description": item["description"],
                        })
        except Exception:
            pass
    return build_report(base, detected)


def format_markdown(report):
    lines = [
        f"### Auditoría de Archivos Expuestos & LFPDPPP Art. 20: {report['target']}",
        "",
        f"**{STR['score']}:** `{report['score']}/100` (**{STR['grade']} {report['grade']}**) | **{STR['status']}:** `{report['status']}`",
        "",
    ]
    if report["exposed_files"]:
        lines.extend([
            f"| {STR['col_path']} | {STR['col_sev']} | {STR['col_detail']} |",
            "| :--- | :---: | :--- |",
        ])
        for d in report["exposed_files"]:
            lines.append(f"| `{d['path']}` | `{d['severity']}` | {d['description']} |")
    else:
        lines.append(STR["rec_ok"])
    lines.append("")
    lines.append(f"> {STR['gen_by']} `https://github.com/TAVARDT-Mexico/escaneo-archivos-expuestos-lfpdppp` | {STR['web_lbl']}: {TOOL_URL}")
    return "\n".join(lines)


def print_scorecard(report):
    filled = round(report["score"] / 5)
    bar = "#" * filled + "-" * (20 - filled)
    print("")
    print("============================================================================")
    print("  TAVARDT: Escáner de Archivos Expuestos & LFPDPPP Art. 20")
    print("============================================================================")
    print(f"  {STR['target']}: {report['target']}")
    print(f"  {STR['score']}:  [{bar}] {report['score']}/100 ({STR['grade']} {report['grade']})")
    print(f"  {STR['status']}: {report['status']}")
    print(f"  {STR['routes_lbl']}: {report['inspected_routes']} | {STR['exposed_lbl']}: {report['exposed_count']}")
    print("----------------------------------------------------------------------------")
    if report["exposed_files"]:
        for d in report["exposed_files"]:
            print(f"  [{d['severity']}] {d['path']} (HTTP 200) - {d['description']}")
        print("----------------------------------------------------------------------------")
    print(f"  {report['recommendation']}")
    print(f"  {STR['web_lbl']}: {TOOL_URL}")
    print(f"  {STR['support_lbl']}: {PORTAL_URL}")
    print("============================================================================")
    print("")


def main():
    args = sys.argv[1:]
    if not args or "-h" in args or "--help" in args:
        print(STR["usage"])
        sys.exit(0)

    target = next((a for a in args if not a.startswith("-")), None)
    if not target:
        print(STR["usage"])
        sys.exit(1)

    report = scan_target(target)
    if "--json" in args:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    elif "--markdown" in args:
        print(format_markdown(report))
    else:
        print_scorecard(report)

    if "--strict" in args and not report["compliant"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
