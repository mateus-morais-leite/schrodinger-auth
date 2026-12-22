# Changelog

Todas as alterações notáveis neste projeto serão documentadas neste arquivo.

O formato é baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/),
e este projeto adere ao [Semantic Versioning](https://semver.org/lang/pt-BR/).

## [Unreleased]

### Planned
- Containerização com `Dockerfile` e `docker-compose.yml`
- Backend de estado distribuído (`RedisStateStore`)
- Tarpit com atraso progressivo e rotas armadilha adicionais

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
