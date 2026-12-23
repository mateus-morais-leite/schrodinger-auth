# Changelog

Todas as alterações notáveis neste projeto serão documentadas neste arquivo.

O formato é baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/),
e este projeto adere ao [Semantic Versioning](https://semver.org/lang/pt-BR/).

## [Unreleased]

## [1.1.0] - 2026-12-23

### Added
- **Modo Reverse Proxy Transparente (`app/proxy.py`, `app/routes/login.py`, `app/routes/dashboard.py`, `app/main.py`):** Quando `UPSTREAM_URL` é configurado, todo tráfego legítimo (`real`) é encaminhado de forma transparente para a aplicação/API real do cliente, enquanto ataques de brute-force e scanners ofensivos são capturados silenciosamente no Universo Espelho sem tocar no upstream.
- **Domínio Público nos Canary Tokens (`PUBLIC_BASE_URL` em `app/deception.py`):** Substituídas URLs `127.0.0.1:8000` fixas por `PUBLIC_BASE_URL` configurável em todos os artefatos isca e rotas armadilha.
- **Resposta Ativa SOAR / Cloudflare WAF (`app/soar.py`):** Dispatcher assíncrono não-bloqueante para bloqueio automático de IP via Cloudflare Firewall IP Access Rules e/ou webhook SOAR genérico (`SOAR_WEBHOOK_URL`), com deduplicação por `(ip, event_type)`, timeouts curtos e modo seguro `SOAR_DRY_RUN=true` por padrão.
- **Kit de Piloto Comercial de 30 Dias (`docs/PILOT_GUIDE.md`, `docker-compose.proxy.yml`):** Guia completo de implantação em 10 minutos atrás de Nginx/Cloudflare, cronograma de rollout seguro e KPIs executivos.
- **Testes de Proxy & SOAR (`tests/test_proxy_and_soar.py`):** Cobertura completa com `httpx.MockTransport` validando encaminhamento real, isolamento de sessões `mirror`, `502 Bad Gateway`, `PUBLIC_BASE_URL`, `SOAR_DRY_RUN`, Cloudflare WAF, webhook genérico e tolerância a falhas.

## [1.0.1] - 2026-12-23

### Added
- **Script de Simulação Local (`scripts/simulate_attack.py`):** CLI automatizado usando `httpx` (com `--url` configurável) para executar em segundos o fluxo completo de demonstração (login real, brute-force até captura `mirror`, sondagem de `/.env` e `/api/v1/secrets`, e disparo de Canary Token embutido).
- **Linter & SAST no CI (`.github/workflows/ci.yml`, `requirements.txt`):** Integrados `ruff check app tests scripts` e `bandit -r app -ll` no pipeline GitHub Actions antes da execução da suíte `pytest`.

### Changed
- **Zero Warnings nos Testes:** Adicionado `httpx2` ao `requirements.txt`, eliminando o `StarletteDeprecationWarning` no `TestClient` (execução limpa com 0 warnings).
- **Hardening de Hashing nas Iscas (`app/deception.py`):** Substituídas chamadas `hashlib.sha1` e `hashlib.md5` por `hashlib.sha256` (resolvendo 100% dos apontamentos `B324` do Bandit sem necessidade de `# nosec`).
- **Qualidade de Código (`ruff`):** Padronização de imports, `datetime.UTC`, literais de dicionário e tratamento explícito de exceções em todo o projeto.

## [1.0.0] - 2026-12-23

### Added
- **Security Headers & Exception Hardening (`app/main.py`):** Middleware global aplicando `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy` e `Content-Security-Policy` estrita (`script-src 'none'`), além de handler global de exceções retornando `500` genérico sem vazamento de stack traces.
- **Cookies Endurecidos (`app/auth.py`, `app/routes/login.py`, `app/config.py`):** Helpers `set_session_cookie` / `clear_session_cookie` aplicando `HttpOnly`, `SameSite=lax` e `Secure` configurável via `COOKIE_SECURE` (`.env.example` e `docker-compose.yml`).
- **Sanitização Forense Reforçada (`app/forensics.py`):** Redação automática de query params sensíveis (`token`, `password`, `secret`, `api_key`, `access_token`) e neutralização de CRLF em `user_agent`, `path`, `ip`, headers e query params.
- **Métricas Visuais SOC Offline (`app/routes/blueteam.py`, `templates/blueteam.html`):** Endpoint `GET /blueteam/api/metrics` retornando eventos por hora (24h UTC), top IPs ofensores, distribuição por tipo de evento, sessões ativas e atraso médio do Tarpit, renderizados via gráficos **SVG inline** compatíveis com CSP sem CDNs externas ou JS.
- **Threat Model (`docs/THREAT_MODEL.md`):** Documentação de engenharia cobrindo ativos, fronteiras de confiança, análise STRIDE, mitigações, limitações/non-goals e checklist de deploy seguro em produção.
- **Cobertura de Testes & CI (`.github/workflows/ci.yml`, `tests/test_hardening_and_metrics.py`, `requirements.txt`):** Pipeline GitHub Actions (Python 3.11 e 3.12) com gate obrigatório `--cov-fail-under=80` usando `pytest-cov`.

## [0.4.0] - 2026-12-23

### Added
- **Alertas SOC em Tempo Real (`app/alerts.py`):** `AlertDispatcher` assíncrono e não-bloqueante compatível com **Discord** (embeds coloridos por severidade), **Slack** (blocos e anexos) e **Telegram** (`sendMessage` com escape HTML), com deduplicação por `(session_id, event_type)`, filtro por `ALERT_MIN_SEVERITY`, timeouts curtos e supressão segura de URLs/tokens em logs de erro.
- **Exportação Compatível com SIEM (`app/siem.py`):** Formatadores puros para **ArcSight CEF:0** (com escape rigoroso contra Log Injection de `|`, `\`, `=` e CRLF), **Elastic Common Schema (ECS 8.11.0 NDJSON)** e **JSONL**.
- **Endpoint de Exportação & Botões SOC (`app/routes/blueteam.py`, `templates/blueteam.html`):** Adicionado `GET /blueteam/api/export?format=cef|ecs|jsonl&limit=500` protegido pela autenticação do Blue Team, além de botões rápidos (`Exportar CEF`, `Exportar ECS`, `Exportar JSONL`) no console `/blueteam`.
- **Integração Assíncrona de Telemetria (`app/forensics.py`, `app/main.py`):** Hook `on_event` resiliente no `ForensicsLogger` conectado ao `AlertDispatcher.dispatch_background`.
- **Configuração de Alertas (`app/config.py`, `.env.example`, `docker-compose.yml`):** Variáveis `ALERTS_ENABLED`, `ALERT_MIN_SEVERITY`, `ALERT_TIMEOUT_SECONDS`, `ALERT_DEDUP_SECONDS`, `DISCORD_WEBHOOK_URL`, `SLACK_WEBHOOK_URL`, `TELEGRAM_BOT_TOKEN` e `TELEGRAM_CHAT_ID`.
- **Testes de Webhooks e SIEM (`tests/test_alerts_and_siem.py`):** Validação com `httpx.MockTransport` cobrindo payloads, escape HTML, deduplicação, tolerância a timeouts/erros HTTP, escape CEF, schema ECS e exportação autenticada.

## [0.3.0] - 2026-12-23

### Added
- **Tarpit Progressivo Assíncrono (`app/tarpit.py`, `app/main.py`):** Atraso linear crescente e limitado (`TARPIT_BASE_DELAY_SECONDS`, `TARPIT_STEP_SECONDS`, `TARPIT_MAX_DELAY_SECONDS`, `TARPIT_ENABLED`) aplicado exclusivamente a sessões `mirror`, sem afetar usuários legítimos (`real`), `/health` ou `/blueteam`.
- **Rotas Armadilha Extras (`app/routes/traps.py`, `app/deception.py`):** Endpoints isca `/.env`, `/.env.production`, `/.git/config`, `/api/v1/export` (JSON e CSV) e `/api/v1/secrets` servindo artefatos sintéticos determinísticos com **Canary Tokens ativos embutidos** e registrando eventos `TRAP_ENDPOINT_TRIGGERED`.
- **Consulta de Sessão no `StateStore` (`get_mirror_session`):** Adicionado suporte a leitura direta de `MirrorSession` em `InMemoryStateStore` e `RedisStateStore` para cálculo de atraso progressivo do Tarpit em ambientes multi-worker.
- **Telemetria SOC Aprimorada (`app/routes/blueteam.py`, `templates/blueteam.html`):** Contador `trap_triggers_count`, indicador `tarpit_enabled` e exibição do backend de estado ativo no console `/blueteam`.
- **Suíte de Testes de Deception Avançada (`tests/test_advanced_deception.py`):** Cobertura da curva do Tarpit, isolamento de atraso entre sessões `real` vs `mirror`, rotas armadilha e disparo encadeado de Canary Tokens embutidos.

## [0.2.0] - 2026-12-23

### Added
- **Persistência Distribuída com Redis (`app/state.py`):** Implementação de `RedisStateStore` (usando *Sorted Sets*, *Hashes* e *TTLs*) para compartilhar janelas de brute-force, sessões `mirror` ativas e registros de Canary Tokens entre múltiplos workers.
- **Factory de Backend de Estado (`build_state_store`):** Seleção via variáveis de ambiente (`STATE_BACKEND=memory|redis`, `REDIS_URL`, `REDIS_KEY_PREFIX`, `CANARY_TTL_SECONDS`) com injeção limpa no `AnomalyDetector` e `DeceptionEngine`.
- **Containerização & Orquestração (`Dockerfile`, `.dockerignore`, `docker-compose.yml`):** Imagem `python:3.12-slim` executando como usuário não-root com Uvicorn multi-worker, *healthcheck* integrado e stack Docker Compose com `redis:7-alpine` (AOF persistente).
- **Endpoint `/health`:** Sonda de *liveness/readiness* reportando status, versão e backend de estado ativo (`memory` ou `redis`), além de exposição de `state_backend` em `/blueteam/api/telemetry`.
- **Testes de Redis & Multi-Worker (`tests/test_redis_store.py`):** Validação com `fakeredis` cobrindo janela deslizante, expiração de sessões, compartilhamento de estado/canaries entre instâncias distintas e `/health`.

## [0.1.0] - 2026-12-22

### Added
- **Núcleo de Autenticação Dual JWT (`app/auth.py`):** Emissão e validação de tokens `HS256` em cookie `HttpOnly` distinguindo sessões do Universo Real (`universe: "real"`) e do Universo Espelho (`universe: "mirror"` + `session_id`), com verificação de credenciais em tempo constante (`secrets.compare_digest`).
- **Motor de Detecção de Anomalias (`app/detector.py`):** Rastreamento *sliding-window* de falhas de login por IP e usuário, detecção de *User-Agents* de automação ofensiva (`sqlmap`, `hydra`, `curl`, etc.) e protocolo `StateStore` desacoplado pronto para futura troca por Redis.
- **Universo Espelho Determinístico (`app/deception.py`):** Geração de dados corporativos sintéticos via `Faker` (`pt_BR`) utilizando o `session_id` como *seed* determinística, garantindo consistência visual e estrutural ao longo de toda a sessão atacante.
- **Canary Tokens HMAC (`app/deception.py`, `app/routes/canary.py`):** Artefatos isca rastreáveis (`backup_clientes_2026.csv`, `credenciais_aws.txt`, `k8s_prod_secrets.env`) servidos em `/canary/{token_id}` com disparo de alerta `CRITICAL` (`CANARY_TRIGGERED`).
- **Telemetria Forense Estruturada (`app/forensics.py`, `app/main.py`):** Logger *thread-safe* em JSONL (`logs/forensics.jsonl`) com timestamp UTC, sanitização de cabeçalhos sensíveis e middleware HTTP para registrar sondagens de rotas feitas por sessões `mirror`.
- **Console SOC Blue Team (`app/routes/blueteam.py`, `templates/blueteam.html`):** Painel web em `/blueteam` com *auto-refresh* e endpoint JSON `/blueteam/api/telemetry`, protegidos por restrição local (`localhost`) ou token (`BLUETEAM_TOKEN`).
- **Interfaces Web Minimalistas (`templates/`):** Portal SSO (`login.html`) e painel administrativo unificado (`dashboard.html`) com paridade visual total entre Universo Real e Universo Espelho.
- **Suíte de Testes Automatizados (`tests/`):** Cobertura com `pytest` e `TestClient` validando login legítimo, captura silenciosa após brute-force, detecção por User-Agent suspeito, consistência do Faker, proteção do `/blueteam` e disparo de Canary Tokens.
