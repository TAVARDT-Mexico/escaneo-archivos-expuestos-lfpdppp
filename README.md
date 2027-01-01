<p align="center">
  <a href="https://ag.tavardt.com/mx/">
    <img src="https://ag.tavardt.com/assets/img/tavardt-banner.png" alt="TAVARDT" width="1024" />
  </a>
</p>

# Auditor de Archivos Expuestos & LFPDPPP Art. 20

[![CI](https://github.com/TAVARDT-Mexico/escaneo-archivos-expuestos-lfpdppp/actions/workflows/ci.yml/badge.svg)](https://github.com/TAVARDT-Mexico/escaneo-archivos-expuestos-lfpdppp/actions/workflows/ci.yml)
[![TAVARDT Diagnóstico Web](https://img.shields.io/badge/TAVARDT-Diagn%C3%B3stico%20Web-1e00ff.svg)](https://tools.tavardt.com/mx/escaneo-archivos-expuestos/)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

LFPDPPP (Art. 20: notificación de vulneraciones de seguridad) y su Reglamento para prevenir exposición de secretos y bases de datos en México.

***

## 1. Rutas Críticas y Filtrado Anti-Falsos-Positivos

A diferencia de escáneres básicos que solo validan HTTP 200, este auditor comprueba firmas de contenido (`.env`, `.git/HEAD`, `.sql`, `.json`, `.aws/credentials`) y descarta páginas HTML soft-404.

***

## 2. Uso Rápido (CLI Sin Dependencias)

```bash
python scanner.py https://su-sitio.com.mx
python scanner.py https://su-sitio.com.mx --markdown --strict
```

```text
============================================================================
  TAVARDT: Escáner de Archivos Expuestos & LFPDPPP Art. 20
============================================================================
  Objetivo: https://su-sitio.com.mx
  Puntuación:  [####################] 100/100 (Nota A+)
  Estado: SEGURO (>= 80)
============================================================================
```

***

## 3. Automatización en GitHub Actions (CI/CD)

```yaml
name: Exposed Files Audit
on: [push, pull_request]

jobs:
  exposed-files:
    runs-on: ubuntu-latest
    steps:
      - uses: TAVARDT-Mexico/escaneo-archivos-expuestos-lfpdppp@v1
        with:
          target: https://su-sitio.com.mx
          strict: "true"
          format: "markdown"
```

***

## 4. Pruebas Automatizadas

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

***

## 5. Preguntas Frecuentes (FAQ Legal y Técnico)

### 1. ¿Cómo previene incidentes bajo el Art. 20 de la LFPDPPP en México?

El Art. 20 exige informar al titular sobre vulneraciones que afecten significativamente sus derechos. Detectar `.env`, `.sql` o `.git` expuestos evita la fuga de credenciales y bases de datos.

### 2. ¿Por qué no genera falsos positivos con páginas de error HTTP 200?

Verifica firmas reales en el cuerpo de la respuesta y descarta páginas HTML de soft-404.

### 3. ¿Qué acciones tomar si el escáner confirma una exposición?

Elimine el archivo del servidor público, configure reglas de denegación en NGINX/Apache/WAF y rote todas las llaves y contraseñas.

### 4. ¿Se puede automatizar en CI/CD con GitHub Actions?

Sí, usando `strict: "true"` para detener cualquier despliegue que exponga archivos críticos.

### 5. ¿Es seguro ejecutarlo en producción?

Sí, solo ejecuta 12 consultas GET de solo lectura sin payloads agresivos.

***

## Enlaces Útiles

* **Escáner Web Gratuito:** https://tools.tavardt.com/mx/escaneo-archivos-expuestos/
* **Portal Corporativo:** https://ag.tavardt.com/mx/
* **Contacto Técnico:** https://ag.tavardt.com/mx/contacto/

***

## Licencia

Distribuido bajo la Licencia MIT. Consulte [LICENSE](LICENSE).

© 2027 TAVARDT. Todos los derechos reservados.
