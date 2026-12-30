# FDC Audit (`fdc-audit`)

**Servidor MCP multiplataforma y CLI autónomo en Python puro para auditoría integral de aplicaciones (9 pilares), ciberseguridad de caja blanca y Red Team autorizado, integridad funcional y edición asistida segura de código.**

`fdc-audit` transforma cualquier cliente compatible con el **Model Context Protocol (MCP)** —así como pipelines CI/CD— en un motor determinista de auditoría de software y control de calidad. Ejecuta analizadores estructurales (AST, contratos, dependencias, seguridad, accesibilidad e infraestructura) directamente sobre disco, blinda el registro de hallazgos con una puerta criptográfica anti-alucinación y genera entregables forenses listos para ingeniería, seguridad y producción.

---

## Características Principales

### 1. Motor Anti-Alucinación y Puerta Criptográfica (`verification_token`)
- **Verificación determinista previa al razonamiento (`audit_verify_evidence`):** comprueba existencia de archivo, rango de líneas, extracto literal exacto, `SHA-256` y sintaxis AST directamente en disco.
- **Pasada adversarial de refutación (`audit_disprove_candidate`):** busca en el repositorio defensas globales y controles relevantes por categoría (middlewares, guardas de autenticación, validadores de esquema, consultas parametrizadas, cabeceras de proxy) y emite un **`verification_token` HMAC-SHA256 de sesión** vinculado a `(repo, archivo, líneas, SHA-256)` **únicamente** cuando se pasa `literal_excerpt` válido inline (flujo consolidado de 1 paso) o existe una verificación previa exacta de `audit_verify_evidence` en la sesión (flujo de 2 pasos).
- **Anti-Skip Gate y triple veredicto (`audit_record_finding`):** exige `verification_token` como parámetro obligatorio (`required`, sin parámetro booleano `disprove_checked`), normaliza alias (`P0`/`critical` → `P0_critico`, `confirmed` → `confirmado`) y valida estrictamente:
  - `confirmado`: exige `reachability`, `input_control`, `impact` y `remediation` no vacíos, y genera automáticamente una plantilla de **prueba de regresión (*Prove-It*)** adaptada al framework de tests del repositorio (`pytest`, `vitest`, `jest`, `phpunit`, `go test`) para todo hallazgo `P0_critico` o `P1_alto`.
  - `requiere_validacion`: exige `holds_if` no vacío y conserva `potential_severity` sin bloquear la convergencia.
  - `rechazado`: exige citar `archivo:línea` verificado físicamente dentro de `repo_root` de la defensa neutralizante.
- **Contraste de APIs por versión (`audit_check_version_docs`), libro mayor incremental (`coverage-ledger.json`), recibos reales (`executed-pillars.json`) y convergencia física anti-trampa (`audit_convergence_block`):** verifica que el `SHA-256` en disco haya cambiado y corre `floor_guard` internamente antes de permitir cerrar hallazgos `P0_critico`/`P1_alto` o avanzar de bloque.

### 2. Operación Multiplataforma, Modo Dual (MCP + CLI) y SBOM CycloneDX v1.5
- **Windows, macOS y Linux:** Python puro con `pathlib.Path`, `encoding="utf-8"` forzado en lecturas/escrituras/subprocesos, `shell=False` y `stdout` exclusivo para JSON-RPC en modo servidor.
- **Tres modos de ejecución desde el mismo binario `fdc-audit`:**
  - `fdc-audit` / `fdc-audit serve`: inicia el servidor MCP por `stdio`.
  - `fdc-audit doctor [--json]`: verifica SO, Python, taxonomías offline CWE/WSTG/MITRE ATT&CK y disponibilidad de escáneres externos opcionales (`semgrep`, `gitleaks`, `bandit`, `osv-scanner`, `trivy`, `ruff`, `syft`) frente al motor nativo en Python.
  - `fdc-audit check <ruta> [--fail-on P0,P1] [--sarif audit.sarif] [--report-language es|en] [--no-floor-guard]`: ejecuta el pipeline determinista (con Floor Guard activo por defecto) en consola o CI/CD devolviendo código de salida `!= 0` ante hallazgos bloqueantes o regresiones.
- **Reconocimiento de stack (`audit_init_and_recon`) y SBOM CycloneDX v1.5 (`audit_generate_sbom`)** con `$schema` oficial `bom-1.5.schema.json`, `metadata.tools.components`, PURL canónico (`%40` en npm scoped, sin prefijo `v` en Go) y degradación elegante sin subprocesos innecesarios.

### 3. Código Limpio, Rendimiento y Seguridad Binaria
- Análisis AST de código inalcanzable (incluyendo bloques anidados), importaciones sin uso respetando `__all__` y re-exports en `__init__.py`, trazas de depuración, bloques comentados, duplicados estructurales AST, balance de docstrings, complejidad ciclomática, consultas N+1, llamadas síncronas bloqueantes en `async def`, fugas de descriptores y verificación de límites en `struct.unpack` y lecturas binarias.

### 4. Integración Políglota, APIs y Concurrencia
- Cruce AST y multi-lenguaje de rutas REST/WebSockets y contratos `snake_case`/`camelCase`, precisión monetaria (`float` vs. `Decimal`), fechas UTC/ISO-8601, fugas de *stack traces*, paginación acotada, *rate-limiting*, bloqueos transaccionales (`FOR UPDATE`) en mutaciones de estado y autoridad del servidor en tiempo real.

### 5. Ciberseguridad de Caja Blanca y Red Team Autorizado (`audit_security_whitebox` + `audit_security_redteam`)
- **Caja Blanca (`audit_security_whitebox`):** 11 dominios de ataque con visitante Python AST dedicado (incluyendo rastreo de alias `from subprocess import run`, `verify=False`, `ssl._create_unverified_context`, `tempfile.mktemp`, `tarfile.extractall` sin filtro y cero falsos positivos en `.exec()` de frameworks GUI o tuplas constantes), matriz de autorización en rutas hermanas (IDOR/escalada), sustitución de alcance (`tenant_id`/`user_id`), encadenamiento de primitivas (`audit_primitives_and_chains`), secretos en código e historial Git, taxonomías **MITRE CWE** / **OWASP WSTG** / **MITRE ATT&CK** offline y **CVSS v3.1 ajustado**.
- **Red Team Autorizado (`audit_security_redteam`):** cosecha de superficie de ataque grey-box, detección de guardas de autenticación solo en cliente (`CWE-602`), vectores de abuso API/protocolo (*mass assignment*, confusión de algoritmo JWT/`none`/`verify_signature=False`, bypass de prefijo `redirect_uri` en OAuth, spoofing de cabeceras `X-Forwarded-For`, CORS con credenciales + comodín/reflexión, SSTI, XXE, inyección de operadores NoSQL, GraphQL Playground/introspección habilitada y WebSockets sin validación de `Origin`/auth) mapeados a **MITRE ATT&CK**, **OWASP WSTG** y **CWE**, síntesis de cadenas multi-paso (*kill-chains*) y arneses de verificación seguros, además de sondeo HTTP/API en vivo no destructivo bajo **Scope Gate estricto** (`authorized_hosts` o `allow_private_target=True` explícito + bloqueo incondicional anti-SSRF/metadata + IP pinning) con recibos criptográficos SHA-256 (`redteam-traffic-evidence.json`) vinculables en *fail-closed* desde `audit_record_finding(traffic_evidence_ids=...)`.

### 6. Calidad Frontend Web y Escritorio UI/UX
- Contraste matemático exacto **WCAG 2.2 AA** $(L_1 + 0.05)/(L_2 + 0.05)$ sobre hojas de estilo web (`CSS`/`SCSS`/`HTML`/`JSX`/`TSX`/`Vue`/`Svelte`) y hojas de estilo de escritorio **Qt QSS** (`.qss` y estilos embebidos), teclado/ARIA, foco visible, tokens vs. hex dispersos, anidamiento de tarjetas, `tabular-nums`, estados `loading/empty/error`, CLS y animaciones GPU.

### 7. Despliegue, Migraciones *Expand-Contract* y VPS
- Auditoría de migraciones SQL/ORM contra operaciones destructivas (`DROP`, `TRUNCATE`, `NOT NULL` sin `DEFAULT`, índices sin `CONCURRENTLY`), paridad `.env.example`, hardening de `Dockerfile`, `docker-compose.yml` (riesgo `DOCKER-USER`), `Nginx`/`Caddy` (cabeceras de seguridad duplicadas `COUNT=1` y bloqueo de `/.git`), `systemd`, inspección solo-lectura TLS/HTTP con guardia anti-SSRF (IPv4/IPv6/NAT64 + `allow_private_target=False` por defecto), confinamiento de `log_file` y manifiesto criptográfico `SHA-256` dual (JSON + `sha256sum`) seguro por defecto (`manifest_action="skip"`).

### 8. Integridad Funcional y de Comportamiento (`audit_functional_integrity`)
- **Botones, acciones y eventos UI (Qt `PySide6`/`PyQt6`, Tkinter y Web `JSX`/`TSX`/`Vue`/`Svelte`/`HTML`):** detecta controles interactivos sin handler conectado, invocaciones accidentales inmediatas en `.connect(self.fn())`, slots inexistentes, handlers vacíos (`pass`/`lambda: None`/`onClick={() => {}}`) y desajustes de aridad señal→slot.
- **Anti-truncado de funciones:** detecta comentarios de omisión LLM (`# ... existing code`), funciones/métodos huecos (`pass`/`...`), funciones tipadas sin retorno válido, expresiones colgantes sin `return` y `except Exception: pass` silenciosos.
- **Comandos, atajos, entrypoints e imports internos:** detecta banderas inactivas de `KGlobalAccel.setShortcut` (`uint32 4` en lugar de `uint32 6`), constantes `COMANDO_*` huérfanas, señales personalizadas emitidas sin `.connect()`, atajos duplicados, subcomandos `argparse`/`click`/`typer` sin despacho o huecos, routers `APIRouter`/`Blueprint` sin montar, entrypoints rotos en `pyproject.toml`/`package.json`, imports internos a módulos/símbolos inexistentes, regresiones estructurales frente a `git HEAD` y ejecución opcional de la suite de pruebas del proyecto en modo headless (`QT_QPA_PLATFORM=offscreen`).

### 9. Reportes Bilingües (`es`/`en`), Cobertura Verificada (`executed-pillars.json`), SARIF v2.1.0 y Guardrails de Edición Asistida
- **`audit_dir=".fdc-audit"` estandarizado y `executed-pillars.json`:** todas las herramientas usan `.fdc-audit` por defecto (confinado en `repo_root` si es ruta relativa) y registran recibos reales de ejecución; el Reporte Forense construye con exactitud la sección **Superficie Realmente Auditada vs. Superficie No Probada**.
- **`report_language: Literal["es", "en"] = "es"`:** mantiene claves JSON/SARIF/CycloneDX en inglés estándar consistente y genera los informes humanos (`REPORTE_FORENSE_AUDITORIA.md`, `RUNBOOK_DESPLIEGUE_VPS.md`, `BITACORA_SESIONES.md`) en español o inglés, adaptando el Runbook PRR al perfil detectado (*Web/VPS* vs. *Escritorio/Local*).
- **Radio de impacto real (`edit_assisted_guardrails(mode="preflight")`):** resuelve por AST importadores directos, re-exportadores, llamadores del símbolo con contexto, rutas API y consumidores frontend (`fetch`/`axios`) afectados, y la lista exacta de pruebas a ejecutar (incluyendo convenciones `tests/` y `pruebas/`).
- **Floor Guard inquebrantable (`edit_assisted_guardrails(mode="floor_guard")`):** inspecciona `git diff`, archivos eliminados (`--diff-filter=D`), **archivos nuevos sin rastrear (`??`)** y umbrales numéricos en `CONSTRAINTS.md` para bloquear nuevas supresiones (`# noqa`, `# type: ignore`, `# nosec`, `@ts-ignore`, `eslint-disable`), tests eliminados/omitidos/enfocados (`.only`, `skip`, `xfail`), aserciones vacuas (`assert True`) o relajación silenciosa de umbrales.

---

## Aprovechamiento Completo del Protocolo MCP

- **18 herramientas con `ToolAnnotations` oficiales** (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) y esquemas de salida tipados (`outputSchema` / `structuredContent`).
- **5 prompts nativos (`@mcp.prompt`):**
  1. `auditoria_completa_convergente` — ejecuta los pilares por bloques hasta dejar `0` hallazgos bloqueantes P0/P1.
  2. `auditoria_rapida_diff` — audita solo cambios recientes (`git diff` + archivos sin rastrear) con validación adversarial y Floor Guard.
  3. `pentesting_caja_blanca` — enfocado en los 11 dominios, fronteras de confianza y encadenamiento de primitivas.
  4. `pentesting_red_team` — evaluación Red Team autorizada (grey-box + sondeo HTTP/API acotado) con mapeo MITRE ATT&CK y cadenas de ataque.
  5. `certificar_despliegue_vps` — audita migraciones Expand-Contract, paridad `.env`, infraestructura y genera el Runbook PRR.
- **5 recursos bajo demanda (`@mcp.resource`):**
  - `audit://ledger/summary` — resumen compacto del libro mayor activo.
  - `audit://findings/open` — listado compacto de hallazgos abiertos.
  - `audit://env/tools-status` — diagnóstico de entorno y escáneres disponibles.
  - `fdc-audit://docs/features` y `fdc-audit://docs/implementations` — referencia rápida integrada.

---

## Instalación y Uso Multiplataforma (Windows, macOS y Linux)

### Ejecución directa con `uvx`
```bash
uvx --from git+https://github.com/fdcprogramer/FDC-audit-MCP.git fdc-audit
uvx --from git+https://github.com/fdcprogramer/FDC-audit-MCP.git fdc-audit doctor
uvx --from git+https://github.com/fdcprogramer/FDC-audit-MCP.git fdc-audit check . --fail-on P0,P1 --sarif audit.sarif
```

### Desarrollo y pruebas locales con `uv`
```bash
git clone https://github.com/fdcprogramer/FDC-audit-MCP.git
cd FDC-audit-MCP
uv sync --extra dev
uv run ruff check .
uv run pytest -v
uv run fdc-audit doctor
```

### Configuración en Clientes MCP (Antigravity, Claude Desktop, Cursor, Windsurf, VS Code)
```json
{
  "mcpServers": {
    "fdc-audit": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/fdcprogramer/FDC-audit-MCP.git",
        "fdc-audit",
        "serve"
      ],
      "timeoutSeconds": 180,
      "disabled": false
    }
  }
}
```

---

## Arquitectura y Licencia

Consulta [ARQUITECTURA_MCP.md](ARQUITECTURA_MCP.md) para el diseño modular y los invariantes de seguridad del transporte `stdio`.

Distribuido bajo licencia **[MIT](LICENSE)** (`Copyright (c) 2026 FDC (fdcprogramer)`). Las taxonomías públicas MITRE CWE, OWASP WSTG y MITRE ATT&CK Enterprise en `src/fdc_audit_mcp/data/` conservan sus términos detallados en `src/fdc_audit_mcp/data/NOTICE`.
