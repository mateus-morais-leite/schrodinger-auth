#!/usr/bin/env python3
"""Interactive local attack & cyber deception simulation script for Schrödinger-Auth.

Runs three end-to-end scenarios against a running gateway instance:
1. Legitimate administrator login (Real Universe).
2. Brute-force attack silently diverted into the Mirror Universe.
3. Reconnaissance on trap endpoints (/.env, /api/v1/secrets) and embedded Canary trigger.

Usage:
    python scripts/simulate_attack.py --url http://127.0.0.1:8000
"""

from __future__ import annotations

import argparse
import re
import sys

import httpx


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Simula acesso legítimo, brute-force, rotas armadilha e Canary Tokens no Schrödinger-Auth.",
    )
    parser.add_argument(
        "--url",
        default="http://127.0.0.1:8000",
        help="URL base do gateway Schrödinger-Auth (padrão: http://127.0.0.1:8000)",
    )
    parser.add_argument(
        "--username",
        default="admin",
        help="Usuário legítimo configurado no gateway (padrão: admin)",
    )
    parser.add_argument(
        "--password",
        default="Admin@2026",
        help="Senha legítima configurada no gateway (padrão: Admin@2026)",
    )
    parser.add_argument(
        "--attacker-ip",
        default="203.0.113.66",
        help="IP simulado via X-Forwarded-For para o cenário de ataque (padrão: 203.0.113.66)",
    )
    return parser.parse_args()


def run_simulation(base_url: str, username: str, password: str, attacker_ip: str) -> int:
    target = base_url.rstrip("/")
    print(f"=== Schrödinger-Auth // Simulação Local ({target}) ===\n")

    # Healthcheck first
    try:
        health = httpx.get(f"{target}/health", timeout=5.0)
        health.raise_for_status()
        health_data = health.json()
        print(
            f"[OK] Gateway saudável | versão={health_data.get('version')} "
            f"| backend={health_data.get('state_backend')}\n"
        )
    except (httpx.HTTPError, ValueError) as exc:
        print(f"[ERRO] Não foi possível conectar em {target}/health: {exc}")
        print("       Certifique-se de iniciar o servidor com: uvicorn app.main:app --reload")
        return 1

    # ------------------------------------------------------------------
    # Fase 1: Login Legítimo (Universo Real)
    # ------------------------------------------------------------------
    print("1) [REAL] Simulando login legítimo de administrador...")
    with httpx.Client(base_url=target, timeout=10.0, follow_redirects=False) as real_client:
        login_resp = real_client.post(
            "/login",
            data={"username": username, "password": password},
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"},
        )
        print(f"   POST /login -> HTTP {login_resp.status_code} (Location: {login_resp.headers.get('location')})")

        dash_resp = real_client.get("/dashboard")
        real_marker = "Mascarada por Política IAM" in dash_resp.text
        print(f"   GET  /dashboard -> HTTP {dash_resp.status_code} | Universo Real confirmado: {real_marker}")
        real_client.get("/logout")
    print()

    # ------------------------------------------------------------------
    # Fase 2: Brute-Force -> Captura Silenciosa no Universo Espelho
    # ------------------------------------------------------------------
    print(f"2) [ATTACK] Simulando brute-force a partir de {attacker_ip}...")
    attacker_headers = {
        "X-Forwarded-For": attacker_ip,
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) DemoSimulator/1.0",
    }
    with httpx.Client(base_url=target, timeout=15.0, follow_redirects=False) as attacker_client:
        for attempt in range(1, 4):
            resp = attacker_client.post(
                "/login",
                data={"username": username, "password": f"wrong-password-{attempt}"},
                headers=attacker_headers,
            )
            print(f"   Tentativa {attempt}/3 (senha errada) -> HTTP {resp.status_code}")

        capture = attacker_client.post(
            "/login",
            data={"username": username, "password": "still-wrong-password-4"},
            headers=attacker_headers,
        )
        print(
            f"   Tentativa 4 (captura silenciosa!) -> HTTP {capture.status_code} "
            f"(Location: {capture.headers.get('location')})"
        )

        mirror_dash = attacker_client.get("/dashboard", headers=attacker_headers)
        mirror_ok = "backup_clientes_2026.csv" in mirror_dash.text
        print(f"   GET  /dashboard (Mirror) -> HTTP {mirror_dash.status_code} | Iscas visíveis: {mirror_ok}\n")

        # ------------------------------------------------------------------
        # Fase 3: Rotas Armadilha (/.env, /api/v1/secrets) + Canary Token
        # ------------------------------------------------------------------
        print("3) [TRAPS & CANARY] Sondando rotas armadilha e disparando Canary Token embutido...")
        env_resp = attacker_client.get("/.env", headers=attacker_headers)
        print(f"   GET  /.env -> HTTP {env_resp.status_code} ({len(env_resp.text)} bytes de credenciais isca)")

        secrets_resp = attacker_client.get("/api/v1/secrets", headers=attacker_headers)
        print(f"   GET  /api/v1/secrets -> HTTP {secrets_resp.status_code} (chaves: {list(secrets_resp.json().get('secrets', {}).keys())})")

        canary_match = re.search(r"/canary/([a-f0-9]+)", env_resp.text)
        if canary_match:
            canary_path = f"/canary/{canary_match.group(1)}"
            canary_resp = attacker_client.get(canary_path, headers=attacker_headers)
            print(
                f"   GET  {canary_path} -> HTTP {canary_resp.status_code} "
                f"[CRITICAL: CANARY_TRIGGERED enviado ao SOC]"
            )
        else:
            print("   [AVISO] Nenhum Canary Token encontrado no payload de /.env")

    print("\n=== Simulação concluída! ===")
    print(f"Abra o Console SOC Blue Team para ver os gráficos, sessões e alertas: {target}/blueteam")
    return 0


if __name__ == "__main__":
    args = parse_args()
    sys.exit(run_simulation(args.url, args.username, args.password, args.attacker_ip))
