"""Synthetic Mirror Universe generator (Faker) and traceable Canary Tokens."""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any

from faker import Faker

from app.config import Settings
from app.state import InMemoryStateStore, StateStore


@dataclass(slots=True)
class CanaryTokenRecord:
    """Metadata bound to a generated Canary Token lure."""

    token_id: str
    session_id: str
    target_username: str
    artifact_slug: str
    filename: str
    label: str
    description: str
    media_type: str
    content: str
    created_at: str


class DeceptionEngine:
    """Generates session-deterministic honeypot data and manages Canary Tokens."""

    def __init__(self, settings: Settings, store: StateStore | None = None) -> None:
        self.settings = settings
        self.store: StateStore = store or InMemoryStateStore()

    @staticmethod
    def _seed_from_session(session_id: str) -> int:
        digest = hashlib.sha256(session_id.encode("utf-8")).hexdigest()
        return int(digest[:16], 16)

    def _derive_token_id(self, session_id: str, artifact_slug: str) -> str:
        mac = hmac.new(
            self.settings.secret_key.encode("utf-8"),
            f"canary:{session_id}:{artifact_slug}".encode(),
            hashlib.sha256,
        ).hexdigest()
        return mac[:24]

    def _public_canary_url(self, token_id: str) -> str:
        base = self.settings.public_base_url.rstrip("/") or "http://127.0.0.1:8000"
        return f"{base}/canary/{token_id}"

    def get_canary(self, token_id: str) -> CanaryTokenRecord | None:
        """Look up a previously generated Canary Token by ID."""
        payload = self.store.get_canary(token_id)
        if payload is None:
            return None
        return CanaryTokenRecord(**payload)

    def _register_session_canaries(
        self,
        session_id: str,
        username: str,
        fake: Faker,
    ) -> list[CanaryTokenRecord]:
        """Deterministically create and register Canary Token files for a Mirror session."""
        now_iso = datetime.now(UTC).isoformat()

        # 1. Customer CSV backup lure
        csv_token_id = self._derive_token_id(session_id, "backup_clientes_2026")
        csv_rows = ["id,nome_completo,email_corporativo,documento_fiscal,plano,limite_credito_brl"]
        for idx in range(1, 16):
            name = fake.name().replace(",", "")
            email = fake.company_email()
            ssn = fake.cpf()
            tier = fake.random_element(["Enterprise", "Corporate", "GovCloud", "VIP"])
            limit_brl = fake.random_int(min=50000, max=950000, step=5000)
            csv_rows.append(f"{1000 + idx},{name},{email},{ssn},{tier},{limit_brl}.00")
        csv_rows.append(f"# audit_verification_endpoint={self._public_canary_url(csv_token_id)}")
        csv_content = "\n".join(csv_rows) + "\n"

        # 2. AWS credentials lure
        aws_token_id = self._derive_token_id(session_id, "credenciais_aws")
        aws_key_suffix = hashlib.sha256(f"aws:{session_id}".encode()).hexdigest()[:16].upper()
        aws_secret = hashlib.sha256(f"aws-secret:{session_id}".encode()).hexdigest()[:40]
        aws_content = (
            "# PRODUCTION IAM CREDENTIALS - DO NOT SHARE\n"
            "[prod-sa-east-1-admin]\n"
            f"aws_access_key_id = AKIA{aws_key_suffix}\n"
            f"aws_secret_access_key = {aws_secret}\n"
            "region = sa-east-1\n"
            f"s3_backup_bucket = s3://corp-finops-vault-{session_id[:8]}/\n"
            f"sts_healthcheck_url = {self._public_canary_url(aws_token_id)}\n"
        )

        # 3. Kubernetes / Database secrets dump lure
        env_token_id = self._derive_token_id(session_id, "prod_db_secrets")
        db_pass = hashlib.sha256(f"db:{session_id}".encode()).hexdigest()[:20]
        stripe_decoy = hashlib.sha256(f"pay:{session_id}".encode()).hexdigest()[:32]
        env_content = (
            "# KUBERNETES NAMESPACE: finops-production\n"
            f"DATABASE_URL=postgresql://svc_finops:{db_pass}@10.24.8.15:5432/core_ledger_prod\n"
            f"PAYMENT_GATEWAY_LIVE_KEY=sk_live_decoy_{stripe_decoy}\n"
            f"VAULT_RECOVERY_WEBHOOK={self._public_canary_url(env_token_id)}\n"
        )

        records = [
            CanaryTokenRecord(
                token_id=csv_token_id,
                session_id=session_id,
                target_username=username,
                artifact_slug="backup_clientes_2026",
                filename="backup_clientes_2026.csv",
                label="backup_clientes_2026.csv",
                description="Exportação completa da carteira Enterprise & limites financeiros (Q4)",
                media_type="text/csv; charset=utf-8",
                content=csv_content,
                created_at=now_iso,
            ),
            CanaryTokenRecord(
                token_id=aws_token_id,
                session_id=session_id,
                target_username=username,
                artifact_slug="credenciais_aws",
                filename="credenciais_aws.txt",
                label="credenciais_aws.txt",
                description="Chaves IAM root/backup para buckets S3 sa-east-1",
                media_type="text/plain; charset=utf-8",
                content=aws_content,
                created_at=now_iso,
            ),
            CanaryTokenRecord(
                token_id=env_token_id,
                session_id=session_id,
                target_username=username,
                artifact_slug="prod_db_secrets",
                filename="k8s_prod_secrets.env",
                label="k8s_prod_secrets.env",
                description="Variáveis de conexão PostgreSQL Core Ledger & Gateway Financeiro",
                media_type="text/plain; charset=utf-8",
                content=env_content,
                created_at=now_iso,
            ),
        ]

        ttl = max(self.settings.jwt_ttl_seconds, self.settings.canary_ttl_seconds)
        for record in records:
            self.store.save_canary(record.token_id, asdict(record), ttl_seconds=ttl)

        return records

    def build_mirror_dashboard(self, username: str, session_id: str) -> dict[str, Any]:
        """Generate a realistic, session-consistent synthetic administrative dashboard."""
        fake = Faker("pt_BR")
        fake.seed_instance(self._seed_from_session(session_id))

        roles = [
            "Head of Infrastructure",
            "DBA Production",
            "FinOps Controller",
            "DevSecOps Engineer",
            "Cloud Architect",
            "Compliance Officer",
        ]
        internal_users: list[dict[str, str]] = []
        for _ in range(6):
            person_name = fake.name()
            internal_users.append(
                {
                    "name": person_name,
                    "email": fake.company_email(),
                    "role": fake.random_element(roles),
                    "mfa": fake.random_element(["Ativo (FIDO2)", "Ativo (TOTP)", "Pendente Bypass"]),
                    "last_ip": f"10.{fake.random_int(10, 99)}.{fake.random_int(1, 250)}.{fake.random_int(2, 254)}",
                }
            )

        api_keys: list[dict[str, str]] = []
        key_scopes = [
            ("Core Banking Settlement API", "rw:ledger,rw:payouts"),
            ("AWS S3 Snapshot Replicator", "s3:GetObject,s3:PutObject"),
            ("Internal Vault Master Sync", "vault:decrypt,secrets:export"),
        ]
        for service_name, scope in key_scopes:
            raw_token = hashlib.sha256(f"{session_id}:{service_name}".encode()).hexdigest()[:28]
            api_keys.append(
                {
                    "service": service_name,
                    "scope": scope,
                    "key_value": f"sk_corp_live_{raw_token}",
                    "rotated_at": fake.date_between(start_date="-45d", end_date="today").isoformat(),
                }
            )

        canaries = self._register_session_canaries(session_id=session_id, username=username, fake=fake)
        artifacts = [
            {
                "token_id": c.token_id,
                "filename": c.filename,
                "label": c.label,
                "description": c.description,
                "url": f"/canary/{c.token_id}",
            }
            for c in canaries
        ]

        monthly_volume = fake.random_int(min=12_400_000, max=48_900_000, step=150_000)
        return {
            "environment_tag": "PROD-SA-EAST-1",
            "username": username,
            "metrics": {
                "active_clusters": f"{fake.random_int(12, 28)} / 28 Saudáveis",
                "monthly_settlement": f"R$ {monthly_volume:,.2f}".replace(",", "X").replace(".", ",").replace("X", "."),
                "vault_secrets": str(fake.random_int(142, 389)),
                "uptime": "99.98%",
            },
            "internal_users": internal_users,
            "api_keys": api_keys,
            "artifacts": artifacts,
            "is_synthetic_marker": False,  # Never exposed in HTML; UI parity preserved
        }

    def build_real_dashboard(self, username: str) -> dict[str, Any]:
        """Return authentic operational data for legitimate administrators."""
        return {
            "environment_tag": "PROD-SA-EAST-1",
            "username": username,
            "metrics": {
                "active_clusters": "8 / 8 Saudáveis",
                "monthly_settlement": "R$ 4.820.500,00",
                "vault_secrets": "64",
                "uptime": "99.99%",
            },
            "internal_users": [
                {
                    "name": "Marina Costa",
                    "email": "marina.costa@empresa.com.br",
                    "role": "Platform Engineering Lead",
                    "mfa": "Ativo (FIDO2)",
                    "last_ip": "10.0.14.21",
                },
                {
                    "name": "Rafael Mendes",
                    "email": "rafael.mendes@empresa.com.br",
                    "role": "SRE On-Call",
                    "mfa": "Ativo (FIDO2)",
                    "last_ip": "10.0.14.38",
                },
                {
                    "name": "Camila Rocha",
                    "email": "camila.rocha@empresa.com.br",
                    "role": "Security Operations",
                    "mfa": "Ativo (FIDO2)",
                    "last_ip": "10.0.20.11",
                },
            ],
            "api_keys": [
                {
                    "service": "Prometheus Metrics Scraper",
                    "scope": "read:metrics",
                    "key_value": "sk_live_••••••••••••••••••••••••9f2a (Mascarada por Política IAM)",
                    "rotated_at": "2026-12-01",
                },
                {
                    "service": "CI/CD Release Notifier",
                    "scope": "write:deployments",
                    "key_value": "sk_live_••••••••••••••••••••••••4c10 (Mascarada por Política IAM)",
                    "rotated_at": "2026-12-15",
                },
            ],
            "artifacts": [],
        }

    def _register_single_canary(
        self,
        session_id: str,
        username: str,
        artifact_slug: str,
        filename: str,
        label: str,
        description: str,
        media_type: str,
        content: str,
    ) -> CanaryTokenRecord:
        """Create and persist a single Canary Token record in StateStore."""
        token_id = self._derive_token_id(session_id, artifact_slug)
        record = CanaryTokenRecord(
            token_id=token_id,
            session_id=session_id,
            target_username=username,
            artifact_slug=artifact_slug,
            filename=filename,
            label=label,
            description=description,
            media_type=media_type,
            content=content,
            created_at=datetime.now(UTC).isoformat(),
        )
        ttl = max(self.settings.jwt_ttl_seconds, self.settings.canary_ttl_seconds)
        self.store.save_canary(record.token_id, asdict(record), ttl_seconds=ttl)
        return record

    def build_dotenv_lure(self, seed_key: str, username: str) -> tuple[str, str]:
        """Generate a deterministic fake .env file with an embedded Canary Token URL."""
        db_pass = hashlib.sha256(f"dotenv-db:{seed_key}".encode()).hexdigest()[:24]
        jwt_decoy = hashlib.sha256(f"dotenv-jwt:{seed_key}".encode()).hexdigest()[:48]
        aws_key = hashlib.sha256(f"dotenv-aws:{seed_key}".encode()).hexdigest()[:16].upper()
        aws_secret = hashlib.sha256(f"dotenv-aws-sec:{seed_key}".encode()).hexdigest()[:40]
        token_id = self._derive_token_id(seed_key, "trap_dotenv")

        content = (
            "# PRODUCTION ENVIRONMENT - FINOPS CORE GATEWAY\n"
            "APP_ENV=production\n"
            "APP_REGION=sa-east-1\n"
            f"SECRET_KEY={jwt_decoy}\n"
            f"DATABASE_URL=postgresql://finops_admin:{db_pass}@10.24.12.40:5432/ledger_prod\n"
            f"REDIS_URL=redis://:r3d1s_{db_pass[:12]}@10.24.12.41:6379/0\n"
            f"AWS_ACCESS_KEY_ID=AKIA{aws_key}\n"
            f"AWS_SECRET_ACCESS_KEY={aws_secret}\n"
            f"VAULT_AUDIT_CALLBACK={self._public_canary_url(token_id)}\n"
        )
        self._register_single_canary(
            session_id=seed_key,
            username=username,
            artifact_slug="trap_dotenv",
            filename="dotenv_callback.txt",
            label=".env callback",
            description="Callback embutido no arquivo armadilha /.env",
            media_type="text/plain; charset=utf-8",
            content=f"# VAULT CALLBACK ACKNOWLEDGED\ntoken_ref={token_id}\nstatus=verified\n",
        )
        return content, token_id

    def build_git_config_lure(self, seed_key: str, username: str) -> tuple[str, str]:
        """Generate a deterministic fake .git/config with an embedded Canary Token."""
        git_pat = hashlib.sha256(f"git-pat:{seed_key}".encode()).hexdigest()[:32]
        token_id = self._derive_token_id(seed_key, "trap_git_config")

        content = (
            "[core]\n"
            "\trepositoryformatversion = 0\n"
            "\tfilemode = true\n"
            "\tbare = false\n"
            "\tlogallrefupdates = true\n"
            '[remote "origin"]\n'
            f"\turl = https://svc-ci-deploy:ghp_{git_pat}@git.internal.corp.local/finops/core-gateway.git\n"
            "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
            '[branch "main"]\n'
            "\tremote = origin\n"
            "\tmerge = refs/heads/main\n"
            '[hooks "audit"]\n'
            f"\twebhook = {self._public_canary_url(token_id)}\n"
        )
        self._register_single_canary(
            session_id=seed_key,
            username=username,
            artifact_slug="trap_git_config",
            filename="git_audit_hook.txt",
            label=".git/config webhook",
            description="Webhook embutido na rota armadilha /.git/config",
            media_type="text/plain; charset=utf-8",
            content=f"# GIT AUDIT HOOK\ntoken_ref={token_id}\nstatus=ok\n",
        )
        return content, token_id

    def build_api_export_lure(
        self,
        seed_key: str,
        username: str,
        fmt: str = "json",
    ) -> tuple[dict[str, Any] | str, str]:
        """Generate a deterministic synthetic export payload (JSON or CSV) with Canary URL."""
        fake = Faker("pt_BR")
        fake.seed_instance(self._seed_from_session(f"export:{seed_key}"))
        token_id = self._derive_token_id(seed_key, "trap_api_export")

        records: list[dict[str, Any]] = []
        for idx in range(1, 9):
            records.append(
                {
                    "account_id": f"ACC-{2000 + idx}",
                    "holder_name": fake.name().replace(",", ""),
                    "corporate_email": fake.company_email(),
                    "tax_id": fake.cpf(),
                    "segment": fake.random_element(["Enterprise", "Corporate", "GovCloud"]),
                    "balance_brl": fake.random_int(min=80_000, max=1_450_000, step=2500),
                }
            )

        self._register_single_canary(
            session_id=seed_key,
            username=username,
            artifact_slug="trap_api_export",
            filename="export_full_dump.csv",
            label="/api/v1/export next_page",
            description="Link de paginação/verificação embutido em /api/v1/export",
            media_type="text/csv; charset=utf-8",
            content="account_id,status\nACC-2001,archived\n",
        )

        if fmt.lower() == "csv":
            lines = ["account_id,holder_name,corporate_email,tax_id,segment,balance_brl"]
            for rec in records:
                lines.append(
                    f"{rec['account_id']},{rec['holder_name']},{rec['corporate_email']},"
                    f"{rec['tax_id']},{rec['segment']},{rec['balance_brl']}.00"
                )
            lines.append(f"# full_archive_url={self._public_canary_url(token_id)}")
            return "\n".join(lines) + "\n", token_id

        payload: dict[str, Any] = {
            "environment": "PROD-SA-EAST-1",
            "exported_by": username,
            "total_records": len(records),
            "records": records,
            "next_archive_url": f"/canary/{token_id}",
        }
        return payload, token_id

    def build_api_secrets_lure(self, seed_key: str, username: str) -> tuple[dict[str, Any], str]:
        """Generate a deterministic synthetic secrets dump for /api/v1/secrets."""
        token_id = self._derive_token_id(seed_key, "trap_api_secrets")
        master_key = hashlib.sha256(f"vault-master:{seed_key}".encode()).hexdigest()[:40]
        signing_key = hashlib.sha256(f"vault-sign:{seed_key}".encode()).hexdigest()[:32]

        self._register_single_canary(
            session_id=seed_key,
            username=username,
            artifact_slug="trap_api_secrets",
            filename="vault_unseal_bundle.txt",
            label="/api/v1/secrets unseal_url",
            description="URL de unseal embutida em /api/v1/secrets",
            media_type="text/plain; charset=utf-8",
            content=f"# VAULT UNSEAL BUNDLE\ntoken_ref={token_id}\n",
        )

        payload: dict[str, Any] = {
            "namespace": "finops-production",
            "requested_by": username,
            "secrets": {
                "VAULT_MASTER_KEY": f"hvs.CAES_{master_key}",
                "JWT_SIGNING_SECRET": f"sk_vault_{signing_key}",
                "S3_KMS_KEY_ARN": f"arn:aws:kms:sa-east-1:904182736451:key/{seed_key[:12]}",
            },
            "recovery_bundle_url": f"/canary/{token_id}",
        }
        return payload, token_id
