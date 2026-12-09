# Validación con repositorios reales — Diciembre 2026

**Objetivo:** medir precisión, paridad, accionabilidad y honestidad de cobertura del motor contra repositorios reales de IdooGroup, no contra el corpus sintético.

**Build usada:** working tree sobre `b33bc2e` (`v0.10.1`) compilado como `0.10.1-local`. Incluye cuatro fixes que **no están en `v0.10.1`** y que son necesarios para interpretar estos resultados:

1. `fix_version` elige el `fixed` de la rama de versión instalada, no el primero del aviso.
2. `govulncheck` descubre y analiza cada `go.mod` anidado del monorepo.
3. Los hallazgos de `govulncheck` se fusionan por `(OSV, módulo)` y gana la traza con símbolo.
4. Severidad `unknown` para avisos sin CVSS, en lugar de dejarla vacía o inventar `info`.

**Herramientas:** Go 1.27.0, govulncheck v1.10.0, Gitleaks v8.30.1, uv 0.12.19, pip-audit 2.10.1, OSV en vivo, EPSS/KEV en vivo. Docker no disponible en la máquina; se usó el binario local. Para Python se resolvió el árbol con `uv pip compile` (Python 3.11, Linux, igual que el `Dockerfile`) y se comparó contra `pip-audit` sobre el mismo lock.

---

## 1. Alcance

| Repo | Stack | Commit | Fecha | Dependencias | Manifests |
|---|---|---|---|---|---|
| `converse-deploy` | Go + Next.js | `b6fef49` | 2026-11-27 | 117 | 4 |
| `bajagas-app-web` | Next.js (npm + pnpm) | `d91d24d` | 2026-10-31 | 1766 | 3 |
| `idooagent` | Go + Vite + voice-agent | `2f6cfed` | 2026-12-08 | 419 | 6 |
| `RobotIA` | Go + Next.js (copia de converse) | sin git | — | 117 | 4 |
| `acr-web-services` | Django (PyPI) | `a700332` | 2026-10-19 | 97 (lock) / 4 (raw) | 2 |

`acr-web-services` se escaneó dos veces: el repo tal cual (4 deps pinneadas, inventario incompleto) y un lock generado con `uv` (97 deps, inventario completo). El lock no está en el repo; se generó para medir precisión, no como cambio propuesto.

Comando base (los excludes son prefijos relativos):

```bash
rastor scan --path <repo> --format json --out <repo>.json \
  --exclude .claude --exclude node_modules --exclude .next \
  --exclude out --exclude dist --exclude backend/data \
  --allow-incomplete
```

`--allow-incomplete` no fue necesario en los cuatro repos Node/Go: terminaron con `coverage.complete=true` e `inventory_complete=true`. En `acr-web-services` sí fue necesario: el `requirements.txt` tiene 25 dependencias sin pin, así que sin la flag el CLI sale con **3**. El lock generado sí completa el inventario.

---

## 2. Resultados

### 2.1 Tabla consolidada

| Repo | Findings | Critical | High | Medium | Low | Unknown | Info | Symbol | Module | Import | Not imported | Duración |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| converse | 28 | 2 | 1 | 7 | 2 | 15 | 1 | 13 | 6 | 8 | 1 | 5.0 s |
| bajagas | 349 | 7 | 187 | 128 | 27 | 0 | 0 | 0 | 0 | 1 | 347 | 14.7 s |
| idooagent | 36 | 0 | 6 | 14 | 1 | 15 | 0 | 12 | 3 | 8 | 13 | 26.4 s |
| RobotIA | 28 | 2 | 1 | 7 | 2 | 15 | 1 | 13 | 6 | 8 | 1 | 5.4 s |
| acr (lock) | 56 | 6 | 37 | 13 | 0 | 0 | 0 | — | — | — | — | n/a |

`Symbol` es reachability confirmada con símbolo; `Module` es módulo/paquete importado sin prueba de símbolo; `Import` es import léxico. Los tiempos son con caché OSV caliente; no representan un escaneo en frío.

En `acr` el escaneo del lock no inspecciona fuentes: los 56 findings quedan en reachability `unknown`. El escaneo del repo sí inspecciona 535 archivos Python y marca los 56 como `import`, pero solo inventaría 4 deps pinneadas. El detalle está en 2.5.

RobotIA reproduce exactamente los 28 hallazgos de converse: mismo `go.mod` y `package.json` (hashes idénticos). No aporta señal nueva; confirma determinismo.

### 2.2 converse-deploy

Hallazgos accionables:

| Severidad | Paquete | Versión | Fix | Reachability | Nota |
|---|---|---|---|---|---|
| critical | `github.com/jackc/pgx/v5` | v5.7.2 | 5.9.0 | module | 2 CVEs (CVE-2026-33816, CVE-2026-33815) |
| low | `github.com/jackc/pgx/v5` | v5.7.2 | 5.9.2 | **symbol** | `SanitizeSQL`; subir a 5.9.2 cierra los tres |
| high | `vite` | 5.4.21 | 6.4.4 | import | 8 avisos en total (1 high, 6 medium, 1 low) |
| — | Go stdlib | v1.27.0 | v1.27.2 | 12 symbol + 3 module | 15 avisos; se corrigen actualizando el toolchain |
| info | `golang.org/x/crypto` | v0.58.0 | 0.58.1-0.2026… | module | GO-2026-5932 |

El caso de pgx es el ejemplo más claro de la diferencia entre “paquete afectado” y “símbolo vulnerable”: los dos críticos están a nivel de módulo; el low de `SanitizeSQL` está confirmado con traza. La acción es una sola: subir pgx a 5.9.2.

Los 15 avisos de stdlib no vienen del `go.mod`, sino del toolchain con el que se compila. Son reales para el binario construido con Go 1.27.0 y se corrigen con Go 1.27.2. Para el piloto hay que fijar el toolchain en CI y en la imagen, no dejarlo al azar.

### 2.3 bajagas-app-web

- 349 hallazgos: 348 SCA + 1 secreto (falso positivo).
- Solo 4 SCA son dependencias directas: `i18next`, `ajv` (dos versiones) y `echarts`.
- El único reachable es `i18next 23.16.8` → fix `26.3.4` (medium, import). Los otros 347 son `not_imported`.
- Los 7 críticos son transitivos y no importados: `jsonpath`, `cross-spawn`, `proxy-addr`, `websocket-driver` (2 versiones, 3 avisos) e `immutable`.
- Causa raíz del volumen: conviven `package-lock.json` y `pnpm-lock.yaml` desincronizados. Rastor escanea la unión de ambos árboles; por eso reporta versiones que `npm audit` no ve (p. ej. `react-router 7.17.0`, `immutable 5.1.6`, `node-forge 1.4.0`).

Esto no es un falso positivo: son dos resoluciones distintas en el mismo repo. El producto debe dejar elegir el package manager o marcar de qué lockfile viene cada finding; hoy el JSON no lo distingue.

### 2.4 idooagent

Escaneo del repo (excluye `backend/data`):

- 6 high: `vite 5.4.21` (import) y `adm-zip 0.5.18` (5 avisos, transitivo, `not_imported`).
- 14 medium: 6 de `vite`, 4 de `adm-zip`, 2 de `glob`, 2 de `minimatch`, 1 de `esbuild`.
- 1 low: `vite`.
- 15 stdlib unknown: 12 confirmados con símbolo, 3 a nivel de módulo.
- El backend Go no tiene hallazgos propios fuera de stdlib.

Escaneo de la máquina de desarrollo (incluye `backend/data`, que está en `.gitignore`):

- **1 credencial real**: una clave `sk-proj-…` de OpenAI en `backend/data/db.json` y en 5 backups. Gitleaks la reporta 6 veces (una por archivo). Es un hallazgo real que `npm audit`/`govulncheck` no pueden ver.
- **274 falsos positivos**: `generic-api-key` matchea el campo `token_hash` (un SHA-256, no un secreto) en `db.json` y sus backups.
- Total del escaneo con datos locales: 316 findings (36 SCA + 280 secretos).

Acción inmediata: rotar la clave, borrar los backups y excluir `backend/data` del escaneo de CI. La clave debe considerarse comprometida aunque el archivo no esté en git: estuvo en disco y en backups. Este hallazgo es de un escaneo local del workspace; un escaneo de CI sobre el checkout no vería `backend/data` porque está ignorado. Refuerza el caso de un escaneo local/pre-commit además del CI.

### 2.5 acr-web-services (Django)

Repo real de IdooGroup: Django + DRF, 535 archivos Python, commit `a700332` (2026-10-19). El `requirements.txt` tiene 29 requisitos, pero solo 4 están pinneados (`Pillow==12.2.0`, `channels==4.1.0`, `channels-redis==4.2.0`, `websockets==17.0.1`); los otros 25 usan `>=` o ningún pin (`Django>=5.0`, `stripe`, `requests>=2.31.0`, `cryptography>=42.0.0`). El `pyproject.toml` solo contiene configuración de Pyright/Ruff, no dependencias.

**Escaneo del repo tal cual:**

- 4 dependencias inventariadas, 2 manifests, 85 findings: 56 SCA + 29 secretos.
- `inventory_complete=false` con 25 razones, una por requisito sin pin. El CLI sale con **3** sin `--allow-incomplete`; el resultado nunca se presenta como limpio.
- Reachability: 535 fuentes Python inspeccionadas; los 56 SCA quedan en `import` (probable).
- Los 56 SCA son todos `Pillow 12.2.0`.

**Escaneo del lock resuelto:**

Para medir precisión PyPI se generó un lock reproducible con `uv pip compile requirements.txt --python-version 3.11 --python-platform linux` (97 deps: 29 directas, 68 transitivas). No se modificó el repo; el lock vive en `.bench/real/`.

| Métrica | Valor |
|---|---:|
| Dependencias | 97 |
| Findings | 56 |
| Critical / High / Medium | 6 / 37 / 13 |
| Avisos OSV únicos | 88 |
| IDs externos únicos (CVE/GHSA/PYSEC/BIT) | 198 |
| Fix `12.3.0` / `13.0.0` | 13 / 43 |
| Fix hacia atrás o igual a 12.2.0 | **0** |

Los 88 avisos de OSV se colapsan en 56 findings porque comparten CVE (GHSA + PYSEC + BIT del mismo issue). Es dedupe por CVE, no pérdida: la unión de IDs externos se conserva en cada finding.

**Acción:** subir `Pillow` a **13.0.0** cubre los 56 hallazgos; 13 avisos se cierran ya en 12.3.0, pero 43 requieren 13.0.0. No hay ningún finding de Django 5.2.20 ni del resto del árbol en el momento del escaneo.

**Paridad con `pip-audit` 2.10.1 sobre el mismo lock:**

| Métrica | Valor |
|---|---:|
| Vulnerabilidades reportadas por `pip-audit` | 67 (1 paquete: Pillow) |
| Vulnerabilidades de `pip-audit` no cubiertas por Rastor | **0** |
| Avisos extra de Rastor | 1 |

El extra es `GHSA-rfgq-q3w2-pmv2` / `CVE-2026-112898` (`BIT-pillow-2026-112898`), “Pillow: Image.quantize() with empty palette leaks uninitialized stack memory”, introducido en 9.1.0 y corregido en 13.0.0. Es un aviso real de OSV que la base de PyPI que usa `pip-audit` no lista. Rastor no pierde ninguno de los 67 y añade uno.

**Límites de esta validación:**

- El repo no tiene lockfile; el resultado completo depende de generarlo. Sin lock, Rastor no adivina versiones y marca el inventario incompleto (correcto, pero exige una acción del equipo).
- `pip-audit` puede resolver las dependencias sin pin por su cuenta; Rastor no. Es una diferencia de producto, no de precisión: Rastor prefiere no inventar el árbol.
- Un `requirements.txt` plano no distingue directas de transitivas: Rastor marcó las 97 como directas (`direct_dependencies=97`), lo que infla el priority de las transitivas. En este repo el único paquete vulnerable (Pillow) es directo, así que no cambió la acción; en un repo con transitivas vulnerables sí puede inflar el orden.
- El `requirements.txt` mezcla dependencias de test (`pytest`, `pytest-django`, `django-stubs`) con producción; sin separación dev/prod, todas se puntúan como producción.
- La inspección de reachability se hizo en el escaneo del repo (535 fuentes); el escaneo del lock no tiene fuentes y deja los 56 en `unknown`, como debe.

**Secretos:** 29 findings, todos `generic-api-key`, **0 credenciales reales identificadas**. Son 5 valores distintos repetidos en ejemplos de OpenAPI:

- 20× un token de ejemplo de 15 caracteres en `OpenApiExample` (`apps/auth/views/password.py`, `apps/auth/views/__init__.py`, `apps/users/views/email.py`) y en `schema.yaml`/`schema.yml`.
- 5× una cabecera JWT de ejemplo truncada (`{"alg":"RS256","kid":"163…`).
- 2× un valor tipo identificador en el ejemplo de `tracking_token`.
- 1× un placeholder con la palabra `secret` en `docs/EVENT_SERVER_SSE.md`.
- 1× una cabecera JWT de ejemplo en `docs/api-login-errors.md`.

El mensaje del HEAD es `security: remove malicious tasks.json and fake font file`; el árbol actual no contiene esos archivos y el escaneo no encuentra credenciales reales. El ruido es de la regla genérica sobre documentación, no del repo.

---

## 3. Paridad contra `npm audit`, `pnpm audit` y `pip-audit`

### npm (`package-lock.json`)

Comparación de pares `paquete|GHSA`:

| Métrica | Valor |
|---|---:|
| Pares reportados por `npm audit` | 199 |
| Pares reportados por Rastor para versiones del `package-lock` | 200 |
| Pares de npm ausentes en Rastor | **0** |
| Pares extra de Rastor | 1 |

El único extra es `path-to-regexp|GHSA-9wv6-86v2-598j`, un alias del mismo CVE-2024-45296 que `npm audit` reporta como `GHSA-37ch-88jc-xwx2`. No es un falso positivo; es el mismo aviso con otro ID.

### pnpm (`pnpm-lock.yaml`)

`pnpm audit` reporta 140 paquetes vulnerables sobre 1380 dependencias: 4 critical, 75 high, 49 moderate, 12 low. Rastor añade 99 pares `paquete|GHSA` que solo existen en el árbol pnpm.

**No comparar 349 findings con 140 vulnerabilities**: Rastor cuenta avisos (varios por paquete y versión); pnpm cuenta paquetes. La comparación correcta es por par paquete/GHSA y por versión.

### PyPI (`requirements.lock`)

Sobre el lock resuelto de `acr-web-services` (97 deps):

| Métrica | Valor |
|---|---:|
| Vulnerabilidades reportadas por `pip-audit` | 67 |
| Paquetes afectados | 1 (`Pillow 12.2.0`) |
| Vulnerabilidades de `pip-audit` ausentes en Rastor | **0** |
| Avisos extra de Rastor | 1 |

El extra (`CVE-2026-112898` / `GHSA-rfgq-q3w2-pmv2`) es un aviso real de Pillow que la base de PyPI de `pip-audit` no incluye. **Rastor cubre el 100% de lo que reporta `pip-audit` y añade un aviso.**

La diferencia de conteo (67 de `pip-audit` vs 56 findings de Rastor) no es una pérdida: Rastor fusiona GHSA, PYSEC y BIT que comparten CVE. Los 88 avisos de OSV conservan 198 IDs externos en 56 findings; los 67 avisos de `pip-audit` caen dentro de esos 56.

---

## 4. Bugs del motor encontrados por la validación

### 4.1 `fix_version` incorrecto (corregido en working tree)

`v0.10.1` tomaba el primer evento `fixed` del aviso. En avisos con varias ramas elegía una versión de otra rama:

| Paquete | Instalada | `v0.10.1` | Correcto |
|---|---|---|---|
| `immutable` | 5.1.4 | 4.3.8 | **5.1.5** |
| `vite` | 5.4.21 | 2.14.2 | **6.4.4** |

Un `fix_version` hacia atrás es peor que no tener fix: induce a un downgrade. El fix añade `Affected`/`AffectedRange` al payload OSV, `FixVersionFor(ecosystem, name, version)` y tests de múltiples ramas. La caché OSV se invalida con `cacheSchema = "v2|"`.

Verificación: `immutable 5.1.4 → 5.1.5`, `vite 5.4.21 → 6.4.4`, y ningún fix hacia atrás en los 349 hallazgos de bajagas.

### 4.2 `govulncheck` se saltaba en monorepos (corregido en working tree)

`v0.10.1` solo ejecutaba govulncheck si `go.mod`/`go.work` estaba en la raíz del path escaneado. En converse, idooagent y RobotIA el módulo está en `backend/`, así que:

- govulncheck no se ejecutaba;
- no había warning;
- `reachability_complete` quedaba en `true`.

Resultado: `v0.10.1` reportaba esos repos como cobertura completa sin análisis simbólico de Go. Ejecutando govulncheck a mano aparecían 13 vulnerabilidades con traza en converse. Es una violación directa del principio de cobertura honesta y bloquea el uso de `v0.10.1` en monorepos Go.

El fix descubre cada `go.mod` desde el inventario, ejecuta govulncheck por módulo y marca `reachability_complete=false` si algún módulo falla. Con el fix, converse pasa de 0 a **13 hallazgos con símbolo** y 15 avisos de stdlib.

### 4.3 Trazas de govulncheck descartadas (corregido en working tree)

govulncheck emite un objeto `finding` por traza. La primera entrada de un aviso puede ser solo el módulo; la traza con símbolo llega después. El parser se quedaba con la primera y perdía la evidencia. Ahora fusiona por `(OSV, módulo)` y conserva la traza más fuerte; además guarda la versión del módulo (`stdlib v1.27.0`), lo que hace accionable el fix `v1.27.2`.

### 4.4 Severidad vacía en avisos sin CVSS (corregido en working tree)

Los avisos de stdlib de Go suelen no traer vector CVSS. Antes el finding quedaba con `severity=""`; ahora es `unknown`, que no es `info` y no se puede confundir con “sin riesgo”.

---

## 5. Falsos positivos y ruido

| Caso | Volumen | Diagnóstico | Acción |
|---|---:|---|---|
| `linkedin-client-id` en `SocialApp.tsx` | 1 | La regla matchea `LinkedInHeading, TwitterHeading`; no hay fix upstream en Gitleaks v8.30.1 | Documentar o baseline |
| `generic-api-key` en `token_hash` | 274 | Un SHA-256 no es un secreto; la regla genérica matchea el nombre del campo | Excluir datos locales o baseline |
| Clave OpenAI en 6 archivos | 6 | Un secreto real, repetido en `db.json` y 5 backups | Rotar, borrar backups, excluir `backend/data` |
| `generic-api-key` en ejemplos OpenAPI (acr) | 29 | 5 valores distintos en `OpenApiExample` y `schema.yaml`: cabeceras JWT truncadas, un token de ejemplo e identificadores | Baseline o excluir docs/schema |
| `requirements.txt` sin pin (acr) | 25 | Cobertura incompleta correcta, pero una razón por requisito | Agregar en una sola razón y exigir lockfile |
| `npm` + `pnpm` en el mismo repo | 99 pares extra | Dos resoluciones distintas, no un FP | Elegir package manager o anotar el lockfile |

Conclusión: la detección de secretos encuentra valor real (la clave de OpenAI en idooagent), pero el ruido es de regla, no del repo. En `acr` los 29 hallazgos son 5 valores de documentación; en idooagent, 274 son hashes `token_hash`. Sin deduplicación, supresión y una regla que ignore documentación, un informe de secretos no es vendible.

---

## 6. Lectura comercial

### Lo que la validación demuestra

1. **Paridad con `npm audit`**: 0 pares perdidos en el árbol npm. No se puede atacar el producto por “te falta lo que ya reporta npm”.
2. **Paridad con `pip-audit`**: 67/67 avisos cubiertos, 0 ausencias y 1 aviso extra real en Pillow. Python deja de ser una promesa: está validado con un repo real, siempre que exista un lock.
3. **Go symbol reachability es el diferencial**: 13 hallazgos confirmados con traza en converse, incluidos stdlib y pgx. `govulncheck` a mano confirma el mismo conjunto. Un SCA de lockfile no da esto.
4. **Cobertura honesta**: los escaneos reales terminaron completos y con límites explícitos; el bug de monorepos demuestra que la honestidad hay que probarla, no declararla. En `acr`, sin lock, el CLI sale con 3 en lugar de inventar versiones.
5. **Secretos en archivos ignorados**: la clave de OpenAI estaba en `backend/data`, fuera de git. Es el tipo de hallazgo que un revisor humano y un audit de dependencias no ven.
6. **Ruido manejable pero real**: 347/348 hallazgos de bajagas son `not_imported`; el valor está en el único reachable y en los 4 directos. En `acr`, 29/29 secretos son ejemplos de documentación. La UI/plataforma debe colapsar por reachability, directness y regla, no mostrar cientos de filas.

### Lo que no se puede prometer todavía

- “Cero falsos positivos”: hay 1 FP de la regla `linkedin-client-id`, 274 de `token_hash` y 29 ejemplos de OpenAPI en `acr`.
- “Cobertura total”: Python está validado en un repo, pero solo después de generar un lock; el repo real no trae lockfile. .NET no está soportado; `go.mod replace/exclude` no se aplica.
- “Python sin lockfile”: Rastor no resuelve versiones sin pin; `pip-audit` sí. Es una decisión de producto (no inventar el árbol), no una paridad pendiente.
- “Prioridad correcta en requirements planos”: un `requirements.txt` no distingue directas de transitivas y Rastor las marca todas como directas.
- “Secretos deduplicados”: la misma credencial aparece una vez por archivo.
- “Fix versions correctas en `v0.10.1`”: no lo son; hace falta `v0.10.2`.
- “Govulncheck cubre monorepos en `v0.10.1`”: no; se salta silenciosamente.

### Oferta de piloto recomendada (hipótesis a validar)

- **Formato:** 90 días, 3 design partners, 10-15 repos por partner, CI-first (GitHub Action + SARIF), sin `rastor serve` expuesto.
- **Worker:** imagen con Go, Gitleaks y govulncheck; toolchain Go fijado; salida JSON/SARIF por escaneo.
- **Entregables:** PR checks, informe semanal de findings nuevos/resueltos, declaración de cobertura por repo y runbook de disputas.
- **Precio:** fee fijo de piloto a cambio de LOI, acceso a repos y feedback semanal. El objetivo de los 90 días no es margen, es medir disposición a pagar, tiempo de remediación y tasa de disputas.
- **ICP:** equipos con Go en producción y monorepos; el diferencial de símbolos se nota más ahí que en un Next.js saturado de transitivas.

### Métricas que decidirán el piloto

| Métrica | Objetivo |
|---|---|
| Repos con cobertura completa o gap explicado | ≥90% |
| Pares npm audit cubiertos | 100% |
| Pares pip-audit cubiertos | 100% |
| Findings accionables revisados (no solo contados) | Muestra semanal |
| Tasa de findings disputados | Medir y reducir |
| Tiempo hasta el primer fix merged | Medir por partner |
| Clave/credencial real detectada | ≥1 caso confirmado |
| Disposición a pagar tras 90 días | LOI firmada |

---

## 7. Siguientes pasos

1. **Publicar `v0.10.2`** con los cuatro fixes (fix_version, módulos anidados, merge de trazas, severidad unknown), tests y changelog. No usar `v0.10.1` para remediación ni para monorepos Go.
2. **Rotar la clave OpenAI** de idooagent y borrar `backend/data/db.json.bak-*`.
3. **Añadir al runbook** que `backend/data`, backups y datos locales se excluyen del escaneo de CI; si se escanean, se hace con deduplicación y supresión.
4. **Cerrar Python en el repo real**: añadir un lockfile (uv, pip-tools o poetry) o pinar `requirements.txt` en `acr-web-services`; sin eso, el CI debe fallar con exit 3 y no presentar el resultado como completo.
5. **Decidir dedupe de secretos**: agrupar por regla + hash de línea o por valor (requiere cambiar la redacción); hoy no existe. Añadir supresión para ejemplos OpenAPI y documentación.
6. **Preparar el piloto comercial** con los cuatro repos como evidencia: converse (Go crítico + stdlib), bajagas (volumen y reachability), idooagent (secreto real), acr (paridad PyPI y ruido de documentación).
