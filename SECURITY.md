# Security Policy — Schrödinger-Auth

## Versões Suportadas

Apenas a linha estável mais recente recebe correções de segurança e atualizações de dependências:

| Versão | Suportada |
| :--- | :---: |
| `1.0.x` | ✅ Sim |
| `< 1.0.0` | ❌ Não |

---

## Reportando uma Vulnerabilidade (Divulgação Responsável)

Se você descobrir uma vulnerabilidade de segurança no **Schrödinger-Auth** (por exemplo, bypass de isolamento entre Universo Espelho e Universo Real, bypass de autenticação no `/blueteam`, falha de sanitização CEF/logs ou vazamento de segredos):

1. **Não abra uma Issue pública** contendo detalhes exploráveis ou *proof-of-concept*.
2. Utilize o recurso **Private Vulnerability Reporting** (GitHub Security Advisories) em:  
   `https://github.com/mateus-morais-leite/schrodinger-auth/security/advisories/new`  
   ou envie um e-mail direto para **xymateusyx@outlook.com** com o assunto `[SECURITY] schrodinger-auth: <resumo>`.
3. Inclua, se possível:
   - Descrição clara do impacto e versão afetada;
   - Passos mínimos de reprodução (ou PoC controlado);
   - Sugestão de mitigação, caso possua.

Comprometemo-nos a acusar o recebimento em até **72 horas** e trabalhar em uma correção coordenada antes da divulgação pública.

---

## Uso Ético e Autorizado

O **Schrödinger-Auth** é uma ferramenta estritamente **defensiva** de *Active Cyber Deception* destinada a Blue Teams, pesquisa em Engenharia de Detecção e fins educacionais.

- Implante este gateway apenas em ambientes, redes e domínios para os quais você possua **autorização explícita**.
- Consulte [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) antes de qualquer deploy em produção (incluindo HTTPS/TLS, `COOKIE_SECURE=true`, isolamento de rede do Redis e conformidade com LGPD/GDPR para retenção de logs forenses).
