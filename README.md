# Schrödinger-Auth — Active Cyber Deception Gateway

> **Camada de Autenticação com Engano Ativo (Cyber Deception) para Blue Teams.**  
> Em vez de alertar o invasor com `403 Forbidden` ou bloqueios abruptos de IP, o **Schrödinger-Auth** coloca a sessão atacante em superposição: emite um JWT criptograficamente válido marcado para o **Universo Espelho** (`universe: "mirror"`), confina o adversário em um painel administrativo sintético hiper-realista populado com *Canary Tokens* rastreáveis e coleta inteligência forense em tempo real.

---

## Sumário
- [Conceito Central](#conceito-central)
- [Fluxo Arquitetural](#fluxo-arquitetural)
- [Stack Tecnológica](#stack-tecnológica)
- [Estrutura do Projeto](#estrutura-do-projeto)
- [Instalação e Execução](#instalação-e-execução)
- [Passo a Passo: Simulando um Ataque](#passo-a-passo-simulando-um-ataque)
- [Executando os Testes Automatizados](#executando-os-testes-automatizados)
- [Aviso de Uso Ético e Educacional](#aviso-de-uso-ético-e-educacional)

---

## Conceito Central

Mecanismos tradicionais de defesa (rate-limiting rígido, `429 Too Many Requests` ou `403 Forbidden`) informam imediatamente ao atacante que sua tentativa foi detectada, incentivando a rotação de proxies, ajuste de *wordlists* ou mudança de vetor.

O **Schrödinger-Auth** adota a filosofia de **Active Cyber Deception**:

1. **Paridade Visual e Temporal:** A verificação de credenciais ocorre em tempo constante (`secrets.compare_digest`). Tanto o administrador real quanto o atacante capturado recebem exatamente o mesmo redirecionamento `HTTP 302 Found` para `/dashboard` com um cookie `HttpOnly` contendo um JWT HS256 assinado.
2. **Isolamento Determinístico por Sessão:** O JWT do invasor carrega `{"universe": "mirror", "session_id": "<uuid>"}`. Usando o `session_id` como *seed* determinística do `Faker`, todos os usuários internos, chaves de API, métricas financeiras e arquivos do cofre permanecem 100% consistentes durante toda a navegação do atacante — sem jamais tocar nos dados reais.
3. **Iscas Rastreáveis (Canary Tokens):** O Universo Espelho apresenta artefatos atrativos (`backup_clientes_2026.csv`, `credenciais_aws.txt`, `k8s_prod_secrets.env`). Qualquer download ou uso externo das URLs embutidas aciona um alerta `CRITICAL` (`CANARY_TRIGGERED`) no console do Blue Team.

---

## Fluxo Arquitetural

```text
                       +-----------------------------+
                       |   POST /login (Credenciais) |
                       +--------------+--------------+
                                      |
                                      v
                 +--------------------+--------------------+
                 |        Motor de Detecção (detector.py)  |
                 | - Falhas por IP >= MAX_FAILED_ATTEMPTS? |
                 | - User-Agent ofensivo (sqlmap/hydra)?   |
                 +---------+---------------------+---------+
                           |                     |
                     [NÃO / LIMPO]         [SIM / ANOMALIA]
                           |                     |
                           v                     v
               +-----------+-----------+   +-----+-----------------------+
               | Credenciais Válidas?  |   | Captura Silenciosa (302)    |
               +----+-------------+----+   | JWT: universe = "mirror"    |
                    |             |        |      session_id = <uuid>    |
                  [SIM]         [NÃO]      +-------------+---------------+
                    |             |                      |
                    v             v                      v
        +-----------+----+  +-----+--------+   +---------+---------------+
        | Login Real 302 |  | 401 Invalid  |   | /dashboard (Honeypot)   |
        | JWT: "real"    |  | +1 Falha IP  |   | - Dados Faker (seed)    |
        +-------+--------+  +--------------+   | - Chaves API sintéticas |
                |                              | - Iscas Canary Tokens   |
                v                              +---------+---------------+
        +-------+--------+                               |
        | /dashboard     |                               v
        | Dados Reais    |                     +---------+---------------+
        +----------------+                     | /canary/{token_id}      |
                                               | -> CANARY_TRIGGERED     |
                                               | -> logs/forensics.jsonl |
                                               | -> Console /blueteam    |
                                               +-------------------------+
```

---

## Stack Tecnológica

- **Python 3.11+** (tipagem estática moderna e `dataclasses`)
- **FastAPI + Uvicorn** (gateway HTTP assíncrono e middleware de telemetria)
- **PyJWT** (assinatura e verificação `HS256` via `SECRET_KEY`)
- **Faker (`pt_BR`)** (geração determinística por sessão de dados corporativos sintéticos)
- **Jinja2 + HTML5/CSS3** (interfaces minimalistas para SSO, Console Cloud e SOC Blue Team)
- **JSONL Estruturado (`logs/forensics.jsonl`)** + `StateStore` abstrato pronto para substituição por **Redis**
- **Pytest + HTTPX** (suíte automatizada cobrindo fluxos reais, brute-force, decepção e canaries)

---

## Estrutura do Projeto

```text
schrodinger-auth/
├── app/
│   ├── __init__.py
│   ├── main.py              # App factory FastAPI e middleware forense do Universo Espelho
│   ├── config.py            # Carregamento seguro de variáveis de ambiente (.env)
│   ├── auth.py              # Emissão/validação JWT dual (real vs mirror) em tempo constante
│   ├── detector.py          # Detecção sliding-window por IP/usuário e User-Agents suspeitos
│   ├── deception.py         # Universo sintético determinístico (Faker) e registro de Canaries
│   ├── forensics.py         # Logger JSONL thread-safe com sanitização de segredos
│   └── routes/
│       ├── login.py         # Autenticação e desvio silencioso para o Universo Espelho
│       ├── dashboard.py     # Renderização unificada do painel (Real ou Espelho)
│       ├── canary.py        # Endpoint armadilha de exfiltração (/canary/{token_id})
│       └── blueteam.py      # Console SOC e API JSON de monitoramento em tempo real
├── templates/
│   ├── login.html           # Portal SSO corporativo
│   ├── dashboard.html       # Console administrativo (compartilhado entre Real e Mirror)
│   └── blueteam.html        # Painel SOC Blue Team com auto-refresh
├── tests/
│   ├── test_auth_flow.py    # Testes de login legítimo, brute-force, UA suspeito e isolamento
│   └── test_canary.py       # Testes de geração determinística e disparo de Canary Tokens
├── logs/                    # Diretório de telemetria forense (ignorado pelo Git)
├── .env.example
├── .gitignore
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

---

## Passo a Passo: Simulando um Ataque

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

## Executando os Testes Automatizados

```bash
pytest -v
```

---

## Aviso de Uso Ético e Educacional

Este projeto foi desenvolvido exclusivamente para **fins educacionais, pesquisa em Engenharia de Detecção, Arquitetura Defensiva (Blue Team) e Cyber Deception**.  
Ao implantar técnicas de *honeypot* ou *deception* em ambientes corporativos reais, assegure conformidade com políticas internas de segurança da informação, LGPD/GDPR (especialmente quanto à retenção de endereços IP e logs de auditoria) e isolamento estrito de rede entre a camada de decepção e sistemas produtivos críticos.
