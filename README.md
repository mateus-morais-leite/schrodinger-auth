# Schrödinger-Auth — Active Cyber Deception Gateway

[![CI](https://github.com/mateus-morais-leite/schrodinger-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/mateus-morais-leite/schrodinger-auth/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v1.1.0-16a34a)](https://github.com/mateus-morais-leite/schrodinger-auth/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Pytest](https://img.shields.io/badge/tested%20with-pytest-0A9EDC?logo=pytest&logoColor=white)](https://docs.pytest.org/)

> **Camada de Autenticação com Engano Ativo (Cyber Deception) para Blue Teams.**  
> Em vez de alertar o invasor com `403 Forbidden` ou bloqueios abruptos de IP, o **Schrödinger-Auth** coloca a sessão atacante em superposição: emite um JWT criptograficamente válido marcado para o **Universo Espelho** (`universe: "mirror"`), confina o adversário em um painel administrativo sintético hiper-realista populado com *Canary Tokens* rastreáveis e coleta inteligência forense em tempo real.

---

## Sumário
- [Conceito Central](#conceito-central)
- [Arquitetura e Fluxo](#arquitetura-e-fluxo)
- [Demo](#demo)
- [Stack Tecnológica](#stack-tecnológica)
- [Estrutura do Projeto](#estrutura-do-projeto)
- [Instalação e Execução](#instalação-e-execução)
- [Passo a Passo: Simulando um Ataque](#passo-a-passo-simulando-um-ataque)
- [Executando os Testes, Linter e SAST](#executando-os-testes-linter-e-sast)
- [Threat Model & Segurança](#threat-model--segurança)
- [Roadmap](#roadmap)
- [Licença e Uso Ético](#aviso-de-uso-ético-e-educacional)

---

## Conceito Central

Mecanismos tradicionais de defesa (rate-limiting rígido, `429 Too Many Requests` ou `403 Forbidden`) informam imediatamente ao atacante que sua tentativa foi detectada, incentivando a rotação de proxies, ajuste de *wordlists* ou mudança de vetor.

O **Schrödinger-Auth** adota a filosofia de **Active Cyber Deception**:

1. **Paridade Visual e Temporal:** A verificação de credenciais ocorre em tempo constante (`secrets.compare_digest`). Tanto o administrador real quanto o atacante capturado recebem exatamente o mesmo redirecionamento `HTTP 302 Found` para `/dashboard` com um cookie `HttpOnly` contendo um JWT HS256 assinado.
2. **Isolamento Determinístico por Sessão:** O JWT do invasor carrega `{"universe": "mirror", "session_id": "<uuid>"}`. Usando o `session_id` como *seed* determinística do `Faker`, todos os usuários internos, chaves de API, métricas financeiras e arquivos do cofre permanecem 100% consistentes durante toda a navegação do atacante — sem jamais tocar nos dados reais.
3. **Iscas Rastreáveis (Canary Tokens):** O Universo Espelho apresenta artefatos atrativos (`backup_clientes_2026.csv`, `credenciais_aws.txt`, `k8s_prod_secrets.env`). Qualquer download ou uso externo das URLs embutidas aciona um alerta `CRITICAL` (`CANARY_TRIGGERED`) no console do Blue Team.

---

## Arquitetura e Fluxo

```mermaid
flowchart TD
    REQ["Requisição HTTP (POST /login)"] --> DET["Motor de Detecção (detector.py)<br/>Sliding-Window por IP/Usuário & User-Agent"]
    DET <--> STATE["StateStore (state.py)<br/>In-Memory ou Redis Multi-Worker"]

    DET -->|"Tráfego Limpo"| CHECK{"Credenciais Válidas?<br/>(tempo constante)"}
    DET -->|"Falhas >= Limite ou UA Ofensivo"| MIRROR_JWT["Emite JWT Mirror (302)<br/>universe: mirror + session_id"]

    CHECK -->|"Não"| FAIL["HTTP 401 Invalid<br/>Incrementa falhas na janela"]
    CHECK -->|"Sim"| REAL_JWT["Emite JWT Real (302)<br/>universe: real"]

    REAL_JWT --> REAL_DASH["/dashboard (Universo Real)<br/>Standalone ou Reverse Proxy (UPSTREAM_URL)"]

    MIRROR_JWT --> MIRROR_DASH["/dashboard (Universo Espelho)<br/>Dados sintéticos Faker (seed = session_id)"]
    MIRROR_JWT --> TARPIT["Tarpit Progressivo (tarpit.py)<br/>Atraso assíncrono crescente por ação"]
    TARPIT --> TRAPS["Rotas Armadilha (traps.py)<br/>/.env · /.git/config · /api/v1/export · /api/v1/secrets"]
    MIRROR_DASH --> CANARY["Canary Tokens (PUBLIC_BASE_URL/canary/{id})<br/>backup_clientes_2026.csv / credenciais_aws.txt"]
    TRAPS --> CANARY
    CANARY <--> STATE

    FAIL --> LOG["Logger Forense (forensics.py)<br/>logs/forensics.jsonl (UTC)"]
    MIRROR_JWT --> LOG
    MIRROR_DASH --> LOG
    TRAPS -->|"HIGH: TRAP_ENDPOINT_TRIGGERED"| LOG
    CANARY -->|"CRITICAL: CANARY_TRIGGERED"| LOG

    LOG --> ALERTS["AlertDispatcher (alerts.py)<br/>Webhooks Discord / Slack / Telegram"]
    LOG --> SOAR["SoarResponder (soar.py)<br/>Cloudflare WAF / SOAR Webhook (Dry-Run)"]
    LOG --> SOC["Console SOC Blue Team (/blueteam)<br/>Sessões, Métricas 24h (SVG) & Export SIEM"]
    SOC --> SIEM["Exportação SIEM (siem.py)<br/>CEF · Elastic ECS (NDJSON) · JSONL"]
    STATE --> SOC
```

---

## Demo

> *Espaço reservado para capturas de tela e GIFs demonstrativos da release `v1.1.0`.*

| Fluxo | Prévia Visual |
| :--- | :--- |
| **1. Portal de Login (SSO)** | `<!-- ![Login SSO](docs/assets/demo-login.png) -->` *(Em breve)* |
| **2. Painel Espelho (Honeypot Determinístico)** | `<!-- ![Mirror Dashboard](docs/assets/demo-mirror-dashboard.png) -->` *(Em breve)* |
| **3. Alerta de Canary Token no `/blueteam`** | `<!-- ![Blue Team SOC Alert](docs/assets/demo-blueteam-alert.png) -->` *(Em breve)* |

---

## Stack Tecnológica

- **Python 3.11+** (tipagem estática moderna e `dataclasses`)
- **FastAPI + Uvicorn** (gateway HTTP assíncrono e middleware de telemetria)
- **PyJWT** (assinatura e verificação `HS256` via `SECRET_KEY`)
- **Faker (`pt_BR`)** (geração determinística por sessão de dados corporativos sintéticos)
- **Jinja2 + HTML5/CSS3** (interfaces minimalistas para SSO, Console Cloud e SOC Blue Team)
- **JSONL Estruturado (`logs/forensics.jsonl`)** + `StateStore` plugável (**In-Memory** ou **Redis** para suporte multi-worker)
- **Docker + Docker Compose** (imagem Python slim não-root com *healthcheck* + Redis 7 AOF)
- **Pytest + HTTPX + FakeRedis** (suíte automatizada cobrindo fluxos reais, brute-force, decepção, canaries e multi-worker Redis)

---

## Estrutura do Projeto

```text
schrodinger-auth/
├── app/
│   ├── __init__.py
│   ├── main.py              # App factory FastAPI, /health e middleware forense do Universo Espelho
│   ├── config.py            # Carregamento seguro de variáveis de ambiente (.env)
│   ├── state.py             # StateStore plugável (InMemoryStateStore e RedisStateStore multi-worker)
│   ├── tarpit.py            # Tarpit progressivo assíncrono para sessões Mirror
│   ├── alerts.py            # Dispatcher assíncrono de webhooks (Discord, Slack, Telegram)
│   ├── soar.py              # Resposta ativa SOAR/WAF (Cloudflare IP Block + Webhook genérico + Dry-Run)
│   ├── proxy.py             # Reverse Proxy assíncrono transparente para UPSTREAM_URL
│   ├── siem.py              # Exportadores SIEM seguros (CEF, Elastic ECS NDJSON, JSONL)
│   ├── auth.py              # Emissão/validação JWT dual (real vs mirror) em tempo constante
│   ├── detector.py          # Detecção sliding-window por IP/usuário e User-Agents suspeitos
│   ├── deception.py         # Universo sintético determinístico (Faker), iscas e registro de Canaries
│   ├── forensics.py         # Logger JSONL thread-safe com sanitização de segredos
│   └── routes/
│       ├── login.py         # Autenticação e desvio silencioso para o Universo Espelho
│       ├── dashboard.py     # Renderização unificada do painel (Real ou Espelho)
│       ├── canary.py        # Endpoint armadilha de exfiltração (/canary/{token_id})
│       ├── traps.py         # Rotas armadilha extras (/.env, /.git/config, /api/v1/export, /api/v1/secrets)
│       └── blueteam.py      # Console SOC e API JSON de monitoramento em tempo real
├── templates/
│   ├── login.html           # Portal SSO corporativo
│   ├── dashboard.html       # Console administrativo (compartilhado entre Real e Mirror)
│   └── blueteam.html        # Painel SOC Blue Team com auto-refresh
├── tests/
│   ├── test_auth_flow.py            # Testes de login legítimo, brute-force, UA suspeito e isolamento
│   ├── test_canary.py               # Testes de geração determinística e disparo de Canary Tokens
│   ├── test_redis_store.py          # Testes de RedisStateStore, compartilhamento multi-worker e /health
│   ├── test_advanced_deception.py   # Testes de Tarpit progressivo e rotas armadilha extras
│   ├── test_alerts_and_siem.py      # Testes de webhooks SOC (mock HTTP) e exportação CEF/ECS/JSONL
│   ├── test_hardening_and_metrics.py # Testes de security headers, cookies, métricas SOC e edge cases
│   └── test_proxy_and_soar.py       # Testes de Reverse Proxy, PUBLIC_BASE_URL e SOAR/Cloudflare WAF
├── .github/
│   └── workflows/
│       └── ci.yml           # Pipeline GitHub Actions (ruff + bandit SAST + pytest >= 80% cov)
├── docs/
│   ├── THREAT_MODEL.md      # Modelo de ameaças STRIDE, limitações e checklist de produção
│   └── PILOT_GUIDE.md       # Guia de piloto comercial de 30 dias em modo Reverse Proxy
├── scripts/
│   └── simulate_attack.py   # Script CLI automatizado para demo local (real + mirror + traps + canary)
├── logs/                    # Diretório de telemetria forense (ignorado pelo Git)
├── Dockerfile               # Imagem Python 3.12-slim não-root com Uvicorn multi-worker
├── docker-compose.yml       # Orquestração gateway standalone + Redis 7 (AOF) com healthchecks
├── docker-compose.proxy.yml # Stack pronta para piloto comercial em modo Reverse Proxy + SOAR
├── .dockerignore
├── CHANGELOG.md
├── LICENSE                  # Licença MIT
├── SECURITY.md              # Política de divulgação responsável e versões suportadas
├── .env.example
├── .gitignore
├── pytest.ini
├── requirements.txt
└── README.md
```

---

## Instalação e Execução

### 1. Clonar e preparar o ambiente virtual

```bash
# Windows (PowerShell)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Linux / macOS
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Configurar variáveis de ambiente

```bash
# Copie o arquivo de exemplo
cp .env.example .env
```

> Gere uma chave forte para `SECRET_KEY` caso deseje testar fora do ambiente local:
> ```bash
> python -c "import secrets; print(secrets.token_hex(32))"
> ```

### 3. Iniciar o servidor localmente

```bash
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Acesse no navegador:
- **Portal de Login:** `http://127.0.0.1:8000/login`
- **Console SOC Blue Team:** `http://127.0.0.1:8000/blueteam`
- **Healthcheck:** `http://127.0.0.1:8000/health`

### 4. Executando com Docker Compose + Redis (Multi-Worker)

Para subir o gateway com múltiplos workers Uvicorn compartilhando estado (falhas de login, sessões `mirror` e Canary Tokens) via **Redis 7**:

```bash
docker compose up --build -d
```

- O serviço sobe em `http://127.0.0.1:8000` com `STATE_BACKEND=redis` e 2 workers Uvicorn.
- O endpoint `GET /health` valida a conectividade com o backend de estado (`memory` ou `redis`), retornando `200 OK` (`{"status": "ok", "version": "1.1.0", "mode": "standalone", "state_backend": "redis"}`) ou `503 Service Unavailable` caso o Redis esteja indisponível.
- Em ambiente Docker, o console Blue Team usa `BLUETEAM_TOKEN` (padrão `change-me-soc-token`, personalizável no `.env`):
  `http://127.0.0.1:8000/blueteam?token=change-me-soc-token`
- Os logs forenses são persistidos no host em `./logs/forensics.jsonl`.

#### Variáveis de Ambiente de Persistência e Deception Avançada (`v0.2.0` / `v0.3.0`)

| Variável | Padrão | Descrição |
| :--- | :--- | :--- |
| `STATE_BACKEND` | `memory` | Backend de estado: `memory` (dev local) ou `redis` (multi-worker/Docker). |
| `REDIS_URL` | `redis://localhost:6379/0` | URL de conexão Redis usada quando `STATE_BACKEND=redis`. |
| `REDIS_KEY_PREFIX` | `schrodinger` | Prefixo de namespace para chaves gravadas no Redis. |
| `CANARY_TTL_SECONDS` | `86400` | Tempo de retenção (em segundos) dos registros de Canary Tokens no `StateStore`. |
| `TARPIT_ENABLED` | `true` | Habilita atraso progressivo assíncrono para sessões `mirror` (zero impacto em sessões `real`). |
| `TARPIT_BASE_DELAY_SECONDS` | `0.2` | Atraso inicial (em segundos) na primeira ação de uma sessão `mirror`. |
| `TARPIT_STEP_SECONDS` | `0.3` | Incremento de atraso (em segundos) a cada nova ação da sessão `mirror`. |
| `TARPIT_MAX_DELAY_SECONDS` | `5.0` | Limite máximo de atraso (em segundos) aplicado pelo Tarpit. |

#### Variáveis de Ambiente de Alertas SOC & Exportação SIEM (`v0.4.0`)

| Variável | Padrão | Descrição |
| :--- | :--- | :--- |
| `ALERTS_ENABLED` | `false` | Habilita disparo assíncrono em background para webhooks externos. |
| `ALERT_MIN_SEVERITY` | `HIGH` | Severidade mínima para alerta (`INFO`, `WARNING`, `HIGH`, `CRITICAL`). |
| `ALERT_TIMEOUT_SECONDS` | `3.0` | Timeout curto por requisição de webhook para nunca travar o gateway. |
| `ALERT_DEDUP_SECONDS` | `30` | Janela de deduplicação por `(session_id, event_type)` contra flood de alertas. |
| `DISCORD_WEBHOOK_URL` | *(vazio)* | URL do webhook do Discord (embeds coloridos por severidade). |
| `SLACK_WEBHOOK_URL` | *(vazio)* | URL do Incoming Webhook do Slack (blocos e anexos). |
| `TELEGRAM_BOT_TOKEN` | *(vazio)* | Token do Bot Telegram para envio via `sendMessage` (HTML escapado). |
| `TELEGRAM_CHAT_ID` | *(vazio)* | ID do chat/canal Telegram de destino. |

Exportação SIEM e métricas visuais autenticadas no console Blue Team:
- `GET /blueteam/api/export?format=cef&limit=500` — **ArcSight CEF:0** (com escape de `|`, `\`, `=` e CRLF).
- `GET /blueteam/api/export?format=ecs&limit=500` — **Elastic Common Schema (ECS 8.11.0)** em NDJSON.
- `GET /blueteam/api/export?format=jsonl&limit=500` — **JSONL bruto** estruturado.
- `GET /blueteam/api/metrics` — Agregações das últimas 24h (eventos/hora, top IPs, distribuição por tipo, atraso médio do Tarpit), exibidas em gráficos **SVG inline** 100% offline no `/blueteam` (compatíveis com `CSP: script-src 'none'`).

#### Modo Reverse Proxy, Canary Tokens Públicos & Resposta Ativa SOAR/WAF (`v1.1.0`)

| Variável | Padrão | Descrição |
| :--- | :--- | :--- |
| `PUBLIC_BASE_URL` | `http://127.0.0.1:8000` | Domínio público HTTPS embutido nas URLs de Canary Tokens (`/.env`, `credenciais_aws.txt`, etc.). |
| `UPSTREAM_URL` | *(vazio)* | URL do app/API real do cliente; quando preenchido, ativa o modo **Reverse Proxy transparente**. |
| `UPSTREAM_TIMEOUT_SECONDS` | `10.0` | Timeout para encaminhamento de requisições legítimas ao upstream. |
| `SOAR_ENABLED` | `false` | Habilita resposta ativa assíncrona em eventos críticos (ex.: `CANARY_TRIGGERED`). |
| `SOAR_DRY_RUN` | `true` | Simula bloqueios em log sem disparar chamadas externas (ideal para a Semana 1 de pilotos). |
| `SOAR_TRIGGER_EVENTS` | `CANARY_TRIGGERED` | Lista CSV de eventos que acionam resposta ativa. |
| `SOAR_TIMEOUT_SECONDS` | `3.0` | Timeout curto por chamada externa de bloqueio/SOAR. |
| `SOAR_DEDUP_SECONDS` | `300` | Janela de deduplicação por `(ip, event_type)` contra chamadas duplicadas ao WAF. |
| `SOAR_WEBHOOK_URL` | *(vazio)* | Webhook SOAR genérico (AWS WAF/Lambda, n8n, Shuffle, Tines, Jira/PagerDuty). |
| `SOAR_AUTH_HEADER` | *(vazio)* | Valor do header `Authorization` enviado ao `SOAR_WEBHOOK_URL`. |
| `CLOUDFLARE_API_TOKEN` | *(vazio)* | Token da API Cloudflare para bloqueio automático de IP (*IP Access Rules*). |
| `CLOUDFLARE_ZONE_ID` | *(vazio)* | Zone ID do Cloudflare (ou use `CLOUDFLARE_ACCOUNT_ID` para nível de conta). |
| `CLOUDFLARE_ACCOUNT_ID` | *(vazio)* | Account ID do Cloudflare (alternativa ao `CLOUDFLARE_ZONE_ID`). |

Para implantar em piloto na frente de uma aplicação existente em menos de 10 minutos, consulte [`docs/PILOT_GUIDE.md`](docs/PILOT_GUIDE.md) e [`docker-compose.proxy.yml`](docker-compose.proxy.yml).

#### Hardening de Cookies & Headers HTTP (`v1.0.0`)

- **Security Headers globais:** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy` e `Content-Security-Policy` estrita (`script-src 'none'`).
- **Cookies endurecidos:** `HttpOnly=True`, `SameSite=lax`, nome configurável via `SESSION_COOKIE_NAME` (padrão `schrodinger_session`) e flag `Secure` controlada por `COOKIE_SECURE` (padrão `false` para dev local HTTP; defina `true` atrás de HTTPS em produção).
- **Redação forense:** Headers e query params sensíveis (`cookie`, `authorization`, `x-blueteam-token`, `token`, `password`, `secret`, `api_key`, `access_token`) são redatados antes de gravar no `logs/forensics.jsonl`.

---

## Passo a Passo: Simulando um Ataque

### Quickstart Automatizado (1 Comando)

Com o servidor rodando em `http://127.0.0.1:8000`, execute o simulador automatizado que percorre login legítimo (`real`), brute-force até a captura no Universo Espelho (`mirror`), sondagem de rotas armadilha (`/.env`, `/api/v1/secrets`) e disparo de Canary Token:

```bash
python scripts/simulate_attack.py --url http://127.0.0.1:8000
```

Em seguida, abra `http://127.0.0.1:8000/blueteam` para visualizar sessões ativas, alertas críticos e gráficos SVG em tempo real.

### Cenário 1 — Acesso Legítimo (Universo Real)
1. Acesse `http://127.0.0.1:8000/login`.
2. Entre com `admin` / `Admin@2026` (configurável no `.env`).
3. Observe o painel real: chaves de API aparecem mascaradas por política IAM e não há arquivos falsos de recuperação expostos.
4. Clique em **Encerrar Sessão**.

### Cenário 2 — Brute-Force Silenciosamente Capturado (Universo Espelho)
1. Em `http://127.0.0.1:8000/login`, erre a senha **3 vezes seguidas** (ex.: `admin` / `123456`). O sistema retornará `Credenciais inválidas` nas 3 primeiras tentativas.
2. Na **4ª tentativa**, envie **qualquer senha incorreta** (ex.: `admin` / `hacked123`).
3. O gateway aceitará silenciosamente o login (`302 Redirect -> /dashboard`) e confiná-lo-á no **Universo Espelho**:
   - Operadores internos, métricas financeiras e chaves `sk_corp_live_...` geradas via `Faker`.
   - Seção **Snapshots & Cofre de Recuperação de Desastres** contendo `backup_clientes_2026.csv`, `credenciais_aws.txt` e `k8s_prod_secrets.env`.

### Cenário 3 — Captura Imediata por Ferramenta Automatizada & Disparo de Canary Token
Execute via terminal (`curl` é identificado automaticamente como User-Agent de automação):

```bash
curl -i -c cookies.txt -X POST http://127.0.0.1:8000/login \
  -d "username=root&password=wrongpassword"
```

Em seguida, baixe uma das iscas no painel espelho (ou clique em `backup_clientes_2026.csv` pelo navegador) e abra `http://127.0.0.1:8000/blueteam` para visualizar:
- A sessão ativa do invasor confinada no honeypot.
- O alerta vermelho **`CRITICAL — CANARY_TRIGGERED`** com IP, headers, User-Agent e artefato exfiltrado gravados em `logs/forensics.jsonl`.

---

## Executando os Testes, Linter e SAST

```bash
ruff check app tests scripts
bandit -r app -ll
pytest -v --cov=app --cov-report=term-missing --cov-fail-under=80
```

---

## Threat Model & Segurança

- **Threat Model (STRIDE, limitações e checklist de produção):** [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)
- **Política de Divulgação Responsável:** [`SECURITY.md`](SECURITY.md)
- **Histórico de Versões:** [`CHANGELOG.md`](CHANGELOG.md)
- **Licença:** [`LICENSE`](LICENSE) (MIT)

---

## Roadmap

- [x] **`v0.1.0` — MVP Core:** Gateway FastAPI, autenticação dual JWT (`real` vs `mirror`), detector *sliding-window* + *User-Agent*, Universo Espelho determinístico com `Faker`, Canary Tokens HMAC, logger forense JSONL, console `/blueteam` e suíte `pytest`.
- [x] **`v0.2.0` — Infra & Persistência:** Containerização com `Dockerfile`, orquestração via `docker-compose.yml` e implementação de `RedisStateStore` para suporte multi-worker.
- [x] **`v0.3.0` — Deception Avançada:** *Tarpit* com atraso progressivo para sessões `mirror` e rotas armadilha extras (ex.: `/api/v1/export` e `/.env`).
- [x] **`v0.4.0` — Alertas & SOC:** Webhooks em tempo real para Discord/Slack/Telegram e exportação de logs compatível com SIEM (CEF / Elastic ECS).
- [x] **`v1.0.0` — Hardening & Docs:** *Threat Model* documentado, security headers, cookies endurecidos, cobertura de testes com `pytest-cov`, CI no GitHub Actions e métricas visuais inline SVG no `/blueteam`.
- [x] **`v1.1.0` — Commercial Pilot (Reverse Proxy & Active Response):** Modo Reverse Proxy transparente (`UPSTREAM_URL`), Canary Tokens com domínio público (`PUBLIC_BASE_URL`), resposta ativa SOAR/Cloudflare WAF (`SOAR_DRY_RUN`), e kit de piloto de 30 dias (`docs/PILOT_GUIDE.md` + `docker-compose.proxy.yml`).

---

## Aviso de Uso Ético e Educacional

Este projeto foi desenvolvido exclusivamente para **fins educacionais, pesquisa em Engenharia de Detecção, Arquitetura Defensiva (Blue Team) e Cyber Deception**.  
Ao implantar técnicas de *honeypot* ou *deception* em ambientes corporativos reais, assegure conformidade com políticas internas de segurança da informação, LGPD/GDPR (especialmente quanto à retenção de endereços IP e logs de auditoria) e isolamento estrito de rede entre a camada de decepção e sistemas produtivos críticos.
