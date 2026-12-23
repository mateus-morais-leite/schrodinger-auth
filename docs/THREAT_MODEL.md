# Threat Model — Schrödinger-Auth (`v1.1.x`)

Este documento descreve o modelo de ameaças, as fronteiras de confiança, a análise **STRIDE**, as limitações conhecidas e o checklist de hardening em produção do **Schrödinger-Auth** sob a ótica de Engenharia de Segurança de Aplicações (AppSec) e Engenharia de Detecção (Blue Team).

---

## 1. Escopo e Superfície de Ataque

### Ativos Protegidos
| Ativo | Criticidade | Descrição |
| :--- | :--- | :--- |
| **Credenciais legítimas (`ADMIN_USERNAME` / `ADMIN_PASSWORD`)** | Crítica | Credenciais reais verificadas em tempo constante (`secrets.compare_digest`). |
| **Chave de assinatura JWT (`SECRET_KEY`)** | Crítica | Garante integridade/autenticidade dos tokens `real` vs `mirror` e derivação HMAC dos Canary Tokens. |
| **Dados operacionais do Universo Real** | Crítica | Exibidos apenas a sessões com JWT `universe: "real"` válido; nunca compartilhados com sessões `mirror`. |
| **Estado distribuído (`RedisStateStore`)** | Alta | Janelas deslizantes de brute-force, metadados de sessões `mirror` e registros de Canary Tokens. |
| **Console SOC (`/blueteam`) & APIs** | Alta | Expõe telemetria forense, exportações SIEM e métricas de atacantes ativos. |
| **Logs Forenses (`logs/forensics.jsonl`)** | Alta | Trilha de auditoria e evidência de incidentes exportável para SIEM (CEF/ECS). |
| **Segredos de Alertas Externos** | Média | Webhook URLs (Discord/Slack) e `TELEGRAM_BOT_TOKEN`. |

### Fronteiras de Confiança
1. **Internet Pública → Gateway FastAPI (`/login`, `/dashboard`, `/canary/*`, `/.env`, `/api/v1/*`):** Entrada não confiável; sujeita a spoofing de headers, força bruta, scanners automatizados e payloads maliciosos.
2. **Gateway → Aplicação Real (`UPSTREAM_URL`, modo Reverse Proxy):** Tráfego legítimo (`real`) encaminhado via `app/proxy.py` com remoção de headers *hop-by-hop* e `X-BlueTeam-Token`, e detecção de loop (`X-Schrodinger-Proxy-Hop` → `508 Loop Detected`). Sessões `mirror` jamais alcançam o upstream.
3. **Gateway → Estado Compartilhado (Redis):** Canal interno multi-worker; deve ser isolado em rede privada com autenticação/TLS.
4. **Gateway → Canais Externos de Alerta & SOAR/WAF (Discord/Slack/Telegram/Cloudflare/SOAR):** Tráfego de saída assíncrono com timeouts curtos; falhas não podem degradar a disponibilidade.
5. **Analista SOC → Console `/blueteam`:** Fronteira administrativa protegida por restrição local (`BLUETEAM_LOCAL_ONLY`) ou token `BLUETEAM_TOKEN` em tempo constante.

---

## 2. Análise STRIDE

| Categoria | Cenário de Ameaça | Mitigação Implementada | Risco Residual / Recomendação |
| :--- | :--- | :--- | :--- |
| **Spoofing (Falsificação)** | Atacante tenta forjar JWT `universe: "real"` ou adivinhar credenciais via *timing attack*. | Assinatura HMAC-SHA256 (`HS256`), `options={"require": ["sub", "universe", "exp"]}` e `secrets.compare_digest` em credenciais e `BLUETEAM_TOKEN`. | Em produção, usar `SECRET_KEY` CSPRNG ≥ 256 bits e considerar migração para IdP/MFA. |
| **Spoofing (Origem IP)** | Atacante falsifica `X-Forwarded-For` para contornar contagem de falhas ou acessar `/blueteam`. | Primeiro hop do `X-Forwarded-For` é sanitizado contra CRLF. | **Alto se exposto diretamente:** deploy obrigatório atrás de proxy reverso confiável que sobrescreva/valide `X-Forwarded-For` e configure `BLUETEAM_TOKEN` forte. |
| **Tampering (Adulteração)** | *Log Injection* via User-Agent, query strings ou campos CEF/HTML em alertas Telegram. | Remoção de CRLF em `forensics.py`, escape rigoroso de `|`, `\`, `=` e `\r\n` em `siem.py` (CEF), e `html.escape()` em `alerts.py` (Telegram). | Armazenar logs em SIEM/storage *append-only* (imutável) fora do host da aplicação. |
| **Repudiation (Repúdio)** | Ações de exfiltração ou sondagem passarem despercebidas sem rastreabilidade. | Middleware registra `MIRROR_ROUTE_PROBE`, `TRAP_ENDPOINT_TRIGGERED`, `CANARY_TRIGGERED` e `MIRROR_CAPTURED` com UTC ISO-8601 e `session_id`. | Sincronizar relógio via NTP e encaminhar logs em tempo real para SIEM externo. |
| **Information Disclosure** | Vazamento de stack traces, cookies JWT via XSS, segredos em query params ou URLs de webhooks em logs. | Global exception handler retorna JSON genérico `500`; cookies `HttpOnly` + `SameSite=lax` + `Secure` configurável (`COOKIE_SECURE`); headers CSP `script-src 'none'`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`; redação de headers e query params sensíveis (`cookie`, `authorization`, `token`, `password`, etc.). | Manter `BLUETEAM_TOKEN` preferencialmente no header `X-BlueTeam-Token` em vez de query string para evitar exposição em histórico de navegador/proxy. |
| **Denial of Service (DoS)** | Flood de requisições ou webhook externo lento/indisponível esgotando workers. | Alertas rodam em background (`dispatch_background`) com timeouts curtos (`ALERT_TIMEOUT_SECONDS=3.0`) e deduplicação por `(session_id, event_type)`; Tarpit é assíncrono (`asyncio.sleep`) com teto (`TARPIT_MAX_DELAY_SECONDS`). | Em ataques volumétricos, manter limite de conexões e rate-limiting de borda (WAF / Nginx / Cloudflare). |
| **Elevation of Privilege** | Atacante confinado no Universo Espelho tenta acessar dados reais ou o console `/blueteam`. | Separação lógica estrita baseada no claim assinado `universe`; rotas `/blueteam/*` protegidas por `_authorize_blueteam`; processo Docker roda como usuário não-root (`schrodinger`). | Isolamento físico/de rede adicional se o gateway for combinado com APIs reais internas. |

---

## 3. Superfície Adicional de Produção (`v1.1.x`: Reverse Proxy & SOAR/WAF)

- **Reverse Proxy (`app/proxy.py`):**
  - *Risco de Proxy Loop / Request Smuggling / Vazamento de Headers Internos:* mitigado pela remoção de headers *hop-by-hop* (RFC 9110, incluindo headers nominados em `Connection`), remoção de `X-BlueTeam-Token` antes de encaminhar ao upstream, timeout configurável (`UPSTREAM_TIMEOUT_SECONDS`) e cabeçalho anti-loop `X-Schrodinger-Proxy-Hop` (retorna `508 Loop Detected`).
  - *Isolamento `mirror` → Upstream:* sessões capturadas no Universo Espelho nunca são encaminhadas ao `UPSTREAM_URL` (nem no `/login`, nem no `/dashboard`, nem na rota catch-all).
- **Resposta Ativa SOAR / Cloudflare WAF (`app/soar.py`):**
  - *Risco de Auto-DoS / Bloqueio Indevido de IP:* mitigado por **`SOAR_DRY_RUN=true` por padrão** (simula bloqueio sem chamadas externas durante pilotos), disparo restrito a eventos de altíssima confiança (`SOAR_TRIGGER_EVENTS=CANARY_TRIGGERED`), deduplicação por `(ip, event_type)` (`SOAR_DEDUP_SECONDS=300`) e exclusão explícita de IPs não bloqueáveis (`127.0.0.1`, `::1`, `localhost`, `unknown`, `testclient`).
  - *Sigilo de Credenciais SOAR:* `CLOUDFLARE_API_TOKEN` e `SOAR_AUTH_HEADER` nunca são registrados em logs forenses ou mensagens de exceção.

---

## 4. O que o Schrödinger-Auth Mitiga

- **Força Bruta & Credential Stuffing:** Absorve ataques acima de `MAX_FAILED_ATTEMPTS` sem emitir `403`/`429` reveladores, preservando o sinal de detecção.
- **Reconhecimento Automatizado:** Detecta scanners/ferramentas ofensivas (`sqlmap`, `hydra`, `nikto`, `gobuster`, `nmap`, `curl`, etc.) e os redireciona silenciosamente para o Universo Espelho.
- **Exfiltração de Credenciais e Arquivos:** Planta *Canary Tokens* HMAC em artefatos do dashboard (`backup_clientes_2026.csv`, `credenciais_aws.txt`, `k8s_prod_secrets.env`) e em rotas armadilha (`/.env`, `/.git/config`, `/api/v1/export`, `/api/v1/secrets`).
- **Exaustão de Tempo de Automação:** O *Tarpit* progressivo desacelera scripts atacantes sem impactar usuários legítimos (`real`).
- **Visibilidade Operacional Rápida:** Alertas deduplicados em tempo real (Discord/Slack/Telegram), métricas visuais offline (`/blueteam`) e exportação pronta para SIEM (CEF / Elastic ECS).

---

## 5. Limitações Conhecidas e Non-Goals

- **Não substitui WAF, MFA ou Rate-Limiting L3/L4/L7:** O Schrödinger-Auth complementa a defesa em profundidade, não atua como barreira única contra DDoS ou exploits de camada de rede.
- **Risco de Fingerprinting do Universo Espelho:** Um atacante sofisticado pode notar padrões sintéticos (ex.: diferenças de volume de dados, CPFs gerados aleatoriamente ou tempo de resposta crescente do Tarpit).
- **Persistência em Arquivo Único (`logs/forensics.jsonl`):** Em deployments com alto volume ou múltiplos hosts/containers, recomenda-se ingestão contínua via Fluent Bit/Vector/Filebeat para SIEM centralizado e rotação de logs.
- **TLS Obrigatório Externamente:** A aplicação não faz terminação TLS diretamente; o uso de `COOKIE_SECURE=true` exige reverse proxy HTTPS (Nginx, Caddy, Traefik, ALB/Cloudflare).
- **Credencial Única de Demonstração:** O gateway MVP utiliza `ADMIN_USERNAME` / `ADMIN_PASSWORD` via `.env`; ambientes corporativos devem integrar a lógica de decisão com seu IdP/banco de usuários real (hashes Argon2id/bcrypt).

---

## 6. Checklist de Deploy Seguro em Produção

- [ ] **HTTPS / TLS 1.3** configurado no proxy reverso na frente do gateway.
- [ ] **`COOKIE_SECURE=true`** habilitado no `.env` de produção.
- [ ] **`SECRET_KEY`** gerada aleatoriamente com ≥ 32 bytes (`python -c "import secrets; print(secrets.token_hex(32))"`).
- [ ] **`ADMIN_PASSWORD`** e **`BLUETEAM_TOKEN`** fortes e únicos (nunca usar valores padrão do `.env.example` / `docker-compose.yml`).
- [ ] **Proxy Reverso Confiável** configurado para sanitizar/sobrescrever `X-Forwarded-For`.
- [ ] **Acesso ao `/blueteam` restrito** via VPN, allowlist de IP ou mTLS, preferindo header `X-BlueTeam-Token`.
- [ ] **Redis isolado** em rede privada, com senha (`requirepass`), ACL mínima e persistência AOF habilitada.
- [ ] **Rotação e ingestão SIEM** configuradas para `/app/logs/forensics.jsonl` (CEF ou Elastic ECS NDJSON).
- [ ] **Webhooks gerenciados como segredos** (Docker Secrets / Vault / variáveis seguras de CI/CD), nunca commitados no Git.
- [ ] **Conformidade LGPD/GDPR** validada para retenção de endereços IP e metadados de sessão.
