#!/usr/bin/env python3
"""Prepara os arquivos fictícios de sandbox, arquivos-isca e baseline SHA-256."""

from __future__ import annotations

import hashlib
import json
import math
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SANDBOX_DIR = REPO_ROOT / "lab_sandbox"
LOGS_DIR = REPO_ROOT / "logs"
BASELINE_FILE = LOGS_DIR / "baseline_hashes.json"

SAMPLE_FILES: dict[str, str] = {
    "relatorio_vendas.txt": (
        "RELATÓRIO MENSAL DE VENDAS (DADOS FICTÍCIOS DE LABORATÓRIO)\n"
        "Unidade: Matriz Sul | Período: Janeiro - Dezembro\n"
        "Item A - Licenças Corporativas: 142 unidades - R$ 42.600,00\n"
        "Item B - Suporte Técnico N2: 38 contratos - R$ 19.000,00\n"
        "Item C - Auditoria Preventiva: 15 projetos - R$ 31.500,00\n"
        "Observação: arquivo utilizado exclusivamente para monitoramento FIM.\n"
    ),
    "clientes_ficticios.csv": (
        "id,nome_fantasia,segmento,cidade,status\n"
        "101,Alfa Tecnologia Ltda,Servicos,Curitiba,ativo\n"
        "102,Beta Logistica SA,Transporte,Joinville,ativo\n"
        "103,Gama Alimentos ME,Varejo,Florianopolis,inativo\n"
        "104,Delta Engenharia Ltda,Construcao,Porto Alegre,ativo\n"
        "105,Epsilon Educacao,Ensino,Londrina,ativo\n"
    ),
    "config_app.json": json.dumps(
        {
            "app_name": "portal-interno-ficticio",
            "environment": "sandbox",
            "version": "1.4.2",
            "logging": {"level": "INFO", "retention_days": 30},
            "security": {"mfa_required": True, "session_timeout_minutes": 15},
        },
        indent=2,
        ensure_ascii=False,
    )
    + "\n",
    "notas_reuniao.txt": (
        "ATA DE REUNIÃO INTERNA — TESTE CONTROLADO\n"
        "Pauta 1: Revisão da política de backups 3-2-1 com retenção offline.\n"
        "Pauta 2: Validação de alertas de integridade em diretórios críticos.\n"
        "Pauta 3: Treinamento trimestral de conscientização contra phishing.\n"
        "Responsável pelo acompanhamento: Equipe Blue Team (Laboratório).\n"
    ),
    "_canary_financeiro.txt": (
        "ARQUIVO-ISCA (CANARY FILE) — NÃO ALTERAR\n"
        "Este arquivo simula um documento financeiro sensível posicionado no topo\n"
        "da listagem alfabética para detecção precoce de alterações em massa.\n"
        "Qualquer modificação ou remoção dispara alerta crítico imediato.\n"
    ),
    "_canary_backup.txt": (
        "ARQUIVO-ISCA (CANARY FILE) — CONTROLE DE INTEGRIDADE\n"
        "Identificador de monitoramento: CANARY-BLUE-TEAM-02\n"
        "Objetivo: atuar como sensor antecipado contra alterações não autorizadas.\n"
    ),
}


def compute_sha256(file_path: Path) -> str:
    """Calcula o hash SHA-256 de um arquivo em blocos."""
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def compute_shannon_entropy(data: bytes) -> float:
    """Calcula a entropia de Shannon (0.0 a 8.0 bits por byte)."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return round(
        -sum((count / total) * math.log2(count / total) for count in counts.values()),
        4,
    )


def main() -> int:
    SANDBOX_DIR.mkdir(parents=True, exist_ok=True)
    LOGS_DIR.mkdir(parents=True, exist_ok=True)

    baseline_entries: dict[str, dict[str, object]] = {}

    print("=== Preparação do Ambiente de Sandbox e Baseline FIM ===\n")
    print(f"{'Arquivo':<28} {'Tipo':<10} {'Bytes':>7} {'Entropia':>9}  {'SHA-256 (prefixo)'}")
    print("-" * 78)

    for filename, content in sorted(SAMPLE_FILES.items()):
        file_path = SANDBOX_DIR / filename
        raw_bytes = content.encode("utf-8")
        file_path.write_bytes(raw_bytes)

        sha256 = compute_sha256(file_path)
        entropy = compute_shannon_entropy(raw_bytes)
        is_canary = filename.startswith("_canary_")

        baseline_entries[filename] = {
            "sha256": sha256,
            "size_bytes": len(raw_bytes),
            "entropy": entropy,
            "is_canary": is_canary,
        }

        kind = "Canary" if is_canary else "Amostra"
        print(f"{filename:<28} {kind:<10} {len(raw_bytes):>7} {entropy:>9.4f}  {sha256[:16]}...")

    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "sandbox_dir": "lab_sandbox",
        "total_files": len(baseline_entries),
        "files": baseline_entries,
    }
    BASELINE_FILE.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print("\nBaseline registrada com sucesso em: logs/baseline_hashes.json")
    print(f"Total de arquivos monitorados: {len(baseline_entries)} (4 amostras + 2 canaries)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
