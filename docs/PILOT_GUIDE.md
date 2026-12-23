# Guia de Piloto Comercial de 30 Dias — Schrödinger-Auth (`v1.1.0`)

Este guia descreve como implantar o **Schrödinger-Auth** em **modo Reverse Proxy transparente** na frente de uma aplicação ou API existente em menos de 10 minutos, sem alterar uma única linha de código do backend do cliente.

---

## 1. Arquitetura do Piloto

```mermaid
flowchart LR
    USER["Usuários & Atacantes"] --> EDGE["Cloudflare / Nginx (HTTPS)"]
    EDGE --> GW["Schrödinger-Auth Gateway<br/>(Reverse Proxy + Deception)"]
    GW -->|"Tráfego Legítimo (real)"| APP["Aplicação / API Real do Cliente<br/>(UPSTREAM_URL)"]
    GW -->|"Brute-Force / Scanner (mirror)"| MIRROR["Universo Espelho + Tarpit<br/>+ Canary Tokens (PUBLIC_BASE_URL)"]
    GW <--> REDIS["Redis 7 (Estado Multi-Worker)"]
    MIRROR -->|"CANARY_TRIGGERED"| SOAR["SOAR / Cloudflare WAF<br/>(Dry-Run → Auto-Block)"]
    MIRROR --> SOC["Alertas Slack/Discord/Telegram<br/>+ Export SIEM (CEF / Elastic ECS)"]
```

---

## 2. Implantação Rápida (10 Minutos)

### Passo 1 — Criar o `.env` do piloto
```bash
cp .env.example .env
```
Defina os valores obrigatórios para o piloto:
```dotenv
UPSTREAM_URL=http://seu-backend-interno:3000
PUBLIC_BASE_URL=https://auth.suaempresa.com.br
SECRET_KEY=<gere-com-secrets-token-hex-32>
BLUETEAM_TOKEN=<token-forte-soc>
COOKIE_SECURE=true
ALERTS_ENABLED=true
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
SOAR_ENABLED=true
SOAR_DRY_RUN=true
```

### Passo 2 — Subir o stack em modo Reverse Proxy
```bash
docker compose -f docker-compose.proxy.yml up --build -d
```

### Passo 3 — Validar saúde e modo Proxy
```bash
curl -s http://127.0.0.1:8000/health
# Esperado: {"status":"ok","version":"1.1.0","mode":"proxy","state_backend":"redis","soar_enabled":true,"soar_dry_run":true}
```

### Passo 4 — Apontar o Nginx / Reverse Proxy de borda
Encaminhe o tráfego de autenticação para `http://127.0.0.1:8000` garantindo que `X-Forwarded-For` seja sobrescrito com `$remote_addr` (evitando spoofing de IP):
```nginx
location / {
    proxy_pass http://127.0.0.1:8000;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```
> **Rollback instantâneo:** se precisar desativar o piloto a qualquer momento, basta voltar `proxy_pass` para o upstream original e recarregar o Nginx (`nginx -s reload`).

---

## 3. Cronograma Recomendado (30 Dias)

| Fase | Período | Objetivo | Configuração |
| :--- | :--- | :--- | :--- |
| **Fase 1 — Observação Segura** | Dias 1–7 | Validar latência zero para usuários reais e calibrar `MAX_FAILED_ATTEMPTS` | `SOAR_DRY_RUN=true`, `ALERTS_ENABLED=true` |
| **Fase 2 — Integração SOC/SIEM** | Dias 8–21 | Conectar Slack/Discord/Telegram e ingerir logs CEF/ECS no SIEM do cliente | `GET /blueteam/api/export?format=ecs` |
| **Fase 3 — Resposta Ativa (WAF)** | Dias 22–30 | Ativar bloqueio automático de IP no Cloudflare WAF / SOAR ao disparar Canary | `SOAR_DRY_RUN=false` + `CLOUDFLARE_API_TOKEN` |

---

## 4. KPIs para Relatório Executivo ao Final do Piloto

Extraia os números diretamente de `GET /blueteam/api/metrics` e `GET /blueteam/api/telemetry`:
1. **Zero impacto em usuários legítimos:** latência adicionada mínima no modo proxy e zero falsos positivos em `real`.
2. **Sessões atacantes capturadas (`captures_total_count`):** ataques de brute-force e scanners contidos antes de atingir o banco/API real.
3. **Tempo desperdiçado de atacantes (`average_tarpit_delay_seconds` × ações em `mirror`).**
4. **Exfiltrações detectadas em tempo real (`canary_alerts_count` + `trap_triggers_count`).**
5. **IPs bloqueados automaticamente via SOAR/Cloudflare WAF.**
