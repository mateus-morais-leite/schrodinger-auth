# Changelog

Todas as alterações notáveis neste projeto serão documentadas neste arquivo.

O formato é baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/),
e este projeto adere ao [Semantic Versioning](https://semver.org/lang/pt-BR/).

## [Unreleased]

### Planned
- *Threat Model* documentado, security headers, cobertura de testes com `pytest-cov` e métricas visuais aprimoradas no `/blueteam`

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
