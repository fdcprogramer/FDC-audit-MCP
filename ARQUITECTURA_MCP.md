# Arquitectura Técnica — FDC Audit (`fdc-audit` v1.2.4)

Este documento describe el diseño interno, el blindaje criptográfico anti-alucinación, el modo dual MCP + CLI y los invariantes multiplataforma de `fdc-audit`.

---

## 1. Diseño Modular (`src/fdc_audit_mcp/`)

| Módulo | Responsabilidad principal |
| --- | --- |
| `models.py` | Enums estrictos (`Verdict`, `UnitStatus`, `Severity`, `ToolState`), tipos `Literal` con normalizadores de alias (`P0`/`critical` → `P0_critico`, `confirmed` → `confirmado`), esquemas `TypedDict` para `outputSchema` MCP, `ReportLanguage = Literal["es", "en"]`, calculadora **CVSS v3.1 ajustada** y carga offline de taxonomías MITRE CWE, OWASP WSTG y MITRE ATT&CK Enterprise. |
| `safe_exec.py` | Recorrido determinista (`pathlib.Path`, excluyendo `.fdc-audit`), confinamiento estricto (`resolve_confined_path`, `resolve_audit_dir`), sanitización ANSI y truncado seguro de salidas, detección multi-idioma de tests (`is_test_file`), subprocesos UTF-8 sin `shell=True` y diagnóstico de entorno (`collect_environment_doctor`). |
| `anti_hallucination.py` | Verificación en disco + AST (`verify_evidence_on_disk`), pasada adversarial hermética (`run_disprove_pass`: solo emite token con `literal_excerpt` verificado o coincidencia exacta en sesión), puerta criptográfica HMAC-SHA256 obligatoria (`verification_token` requerido, sin `disprove_checked`), validación estricta por veredicto, generador de plantillas *Prove-It* y contraste de APIs por versión (`check_version_docs`). |
| `ledger.py` | Sincronización incremental de `coverage-ledger.json` (particionado por unidad sin truncar el total de archivos), recibos de cobertura real (`executed-pillars.json`) y controlador de bucle cerrado con verificación física de cambio `SHA-256` + `floor_guard_diff` interno (`manage_convergence_block`). |
| `recon_sbom.py` | Reconocimiento de lenguajes, frameworks (web, escritorio y testing), manifiestos y puntos de entrada + generador nativo de SBOM **CycloneDX v1.5**. |
| `clean_code_perf.py` | Análisis AST de código inalcanzable (incluidos bloques anidados), imports sin uso respetando `__all__`, duplicados estructurales AST, complejidad ciclomática, N+1, bloqueos síncronos en `async`, fugas y seguridad en `struct.unpack`/buffers binarios. |
| `polyglot_contracts.py` | Cruce de contratos backend↔frontend con campos extraídos por AST, precisión `Decimal`, fechas UTC, paginación, *rate-limiting*, bloqueos `FOR UPDATE` en mutaciones de estado y autoridad del servidor en tiempo real. |
| `security_whitebox.py` | 11 dominios de caja blanca con visitante Python AST para `eval`/`exec`/deserialización/`shell=True`/SQLi/`verify=False`/`ssl._create_unverified_context`/`tempfile.mktemp`/`tarfile.extractall` (con seguimiento de alias `ImportFrom`, inmune a `.exec()` de frameworks GUI y tuplas constantes), matriz de auth en rutas hermanas, sustitución de alcance, primitivas y escaneo de secretos (working tree + historial Git). |
| `security_redteam.py` | Motor Red Team autorizado: cosecha de superficie grey-box, detección de guardas auth solo en cliente, vectores adversariales de abuso API/protocolo (incluido NoSQL, GraphQL IDE, WebSocket CSWH y JWT sin firma, inmune a comentarios/docstrings) mapeados a MITRE ATT&CK/WSTG/CWE, síntesis de cadenas multi-paso y sondeo HTTP/API no destructivo bajo Scope Gate estricto (IP pinning + `allow_private_target=True` explícito + bloqueo anti-SSRF) con recibos SHA-256 (`redteam-traffic-evidence.json`) verificables *fail-closed* en `audit_record_finding`. |
| `frontend_uiux.py` | Contraste matemático **WCAG 2.2 AA** en CSS/SCSS/HTML/JSX/TSX/Vue/Svelte y hojas **Qt QSS**, teclado/ARIA, foco visible, tokens, anidamiento de tarjetas, `tabular-nums`, estados, CLS y animaciones GPU. |
| `functional_integrity.py` | Motor de integridad funcional: verificación AST/UI de botones y acciones (Qt, Tkinter, Web), handlers rotos o con aridad incompatible, anti-truncado de funciones y marcadores LLM, comandos/atajos/KGlobalAccel/CLI/routers, entrypoints e imports internos, regresiones frente a `git HEAD` y ejecución headless opcional de pruebas (`QT_QPA_PLATFORM=offscreen`). |
| `deploy_vps.py` | Auditoría *Expand-Contract* de migraciones, paridad `.env.example`, hardening de Dockerfile/Compose (`DOCKER-USER`)/Nginx (`COUNT=1`)/systemd, inspección TLS/HTTP con prevención SSRF (IPv4/IPv6/NAT64 + pinning TLS), confinamiento de `log_file` y manifiesto `SHA-256` dual (JSON + `sha256sum`) protegido por defecto (`manifest_action="skip"`). |
| `editing_guardrails.py` | Radio de impacto estructural AST + multi-lenguaje (`preflight_edit_impact`) y Floor Guard inquebrantable (`floor_guard_diff`) sobre `git diff HEAD` (staged + unstaged), archivos eliminados (`+++ /dev/null`), archivos nuevos sin rastrear (`??`), saldo neto de supresiones por `(archivo, tipo)`, exclusión de prosa y umbrales de `CONSTRAINTS.md`. |
| `reporting.py` | Bitácora acumulativa por sesión, exportación `findings.json` y **SARIF v2.1.0** (`semanticVersion`, `uriBaseId="%SRCROOT%"`, `partialFingerprints` invariantes a desplazamiento de líneas y redacción PEM completa), Reporte Forense bilingüe (`es`/`en`) con pruebas *Prove-It* y sección verificable **Superficie Realmente Auditada vs. Superficie No Probada** (`executed-pillars.json`), más Runbook PRR adaptado al perfil (*Web/VPS* vs. *Escritorio/Local*). |
| `server.py` | Servidor MCP sobre `stdio` con 18 herramientas anotadas (esquemas planos `type: "array"` sin `anyOf` en listas opcionales, `ToolAnnotations` con `openWorldHint=True` solo en `audit_security_whitebox`, `audit_security_redteam` y `audit_inspect_vps_and_manifest`, `Field(description=...)` en cada parámetro, `enum` en selectores y `structured_output=True`), memoria de sesión `(repo_root, audit_dir)`, `audit_dir=".fdc-audit"`, 5 prompts nativos y 5 recursos bajo demanda (`audit://*` y `fdc-audit://docs/*`). |
| `cli.py` | Punto de entrada dual (`fdc-audit serve`, `fdc-audit doctor`, `fdc-audit check <ruta> --fail-on P0,P1 --sarif audit.sarif [--no-floor-guard]`). |

---

## 2. Invariantes de Seguridad y Portabilidad

1. **Canal `stdout` exclusivo para JSON-RPC en modo `serve`:** todo logging interno usa `logging` dirigido a `sys.stderr`; únicamente los subcomandos CLI `doctor` y `check` escriben resúmenes a `stdout`.
2. **UTF-8 multiplataforma obligatorio:** todas las lecturas/escrituras de disco y ejecuciones de subprocesos fuerzan `encoding="utf-8"` (`errors="replace"` cuando corresponde) para garantizar paridad en Windows, macOS y Linux.
3. **Cero `shell=True` y aislamiento offline:** subprocesos con listas explícitas de argumentos, `stdin=DEVNULL`, timeouts y variables `GOTOOLCHAIN=local`, `GOPROXY=off`, `npm_config_offline=true`, `CARGO_NET_OFFLINE=true`, `PIP_NO_INDEX=1`, `PYTHONUTF8=1`.
4. **Puerta criptográfica anti-skip:** `audit_record_finding` verifica mediante `hmac.compare_digest` un token emitido en la sesión actual tras comprobar el `SHA-256` en disco y ejecutar la pasada adversarial.

---

## 3. Verificación y Extensibilidad

```bash
uv sync --extra dev
uv run ruff check .
uv run pytest -v
uv run fdc-audit doctor
```
