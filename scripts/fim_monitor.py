#!/usr/bin/env python3
"""Monitor de Integridade de Arquivos (FIM) com detecção de entropia e canary files."""

from __future__ import annotations

import argparse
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
ALERTS_LOG = LOGS_DIR / "fim_alerts.log"

HIGH_ENTROPY_THRESHOLD = 7.2
BASELINE_NORMAL_ENTROPY_CEIL = 6.5
MASS_MODIFICATION_THRESHOLD = 3


def compute_sha256(file_path: Path) -> str:
    """Calcula o hash SHA-256 de um arquivo."""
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


def build_alert(
    rule: str,
    severity: str,
    target: str,
    message: str,
    mitre: str = "T1486",
) -> dict[str, str]:
    """Cria um registro estruturado de alerta FIM."""
    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "rule": rule,
        "severity": severity,
        "mitre_attack": mitre,
        "target": target,
        "message": message,
    }


def scan_integrity() -> list[dict[str, str]]:
    """Compara o estado atual de lab_sandbox com o baseline SHA-256."""
    if not BASELINE_FILE.exists():
        raise FileNotFoundError(
            "Baseline não encontrada. Execute primeiro: python scripts/setup_lab_files.py"
        )
    if not SANDBOX_DIR.exists():
        raise FileNotFoundError(
            "Diretório lab_sandbox/ não encontrado. Execute primeiro: python scripts/setup_lab_files.py"
        )

    baseline_data = json.loads(BASELINE_FILE.read_text(encoding="utf-8"))
    expected_files: dict[str, dict[str, object]] = baseline_data["files"]

    current_files = {
        p.name: p for p in sorted(SANDBOX_DIR.iterdir()) if p.is_file()
    }

    alerts: list[dict[str, str]] = []
    impacted_baseline_count = 0

    for filename, expected in expected_files.items():
        is_canary = bool(expected.get("is_canary", False))
        expected_hash = str(expected["sha256"])
        expected_entropy = float(expected["entropy"])

        if filename not in current_files:
            impacted_baseline_count += 1
            if is_canary:
                alerts.append(
                    build_alert(
                        "CANARY_TRIGGERED",
                        "CRÍTICO",
                        filename,
                        "Arquivo-isca (canary) removido do diretório monitorado.",
                    )
                )
            else:
                alerts.append(
                    build_alert(
                        "FILE_DELETED",
                        "ALTO",
                        filename,
                        "Arquivo monitorado ausente em relação ao baseline.",
                    )
                )
            continue

        current_path = current_files[filename]
        raw_bytes = current_path.read_bytes()
        current_hash = compute_sha256(current_path)
        current_entropy = compute_shannon_entropy(raw_bytes)

        if current_hash != expected_hash:
            impacted_baseline_count += 1
            if is_canary:
                alerts.append(
                    build_alert(
                        "CANARY_TRIGGERED",
                        "CRÍTICO",
                        filename,
                        "Arquivo-isca (canary) alterado fora do padrão autorizado.",
                    )
                )
            else:
                alerts.append(
                    build_alert(
                        "HASH_MISMATCH",
                        "ALTO",
                        filename,
                        f"Hash SHA-256 divergente (esperado {expected_hash[:12]}..., atual {current_hash[:12]}...).",
                    )
                )

            if (
                current_entropy >= HIGH_ENTROPY_THRESHOLD
                and expected_entropy < BASELINE_NORMAL_ENTROPY_CEIL
            ):
                alerts.append(
                    build_alert(
                        "HIGH_ENTROPY_SPIKE",
                        "ALTO",
                        filename,
                        f"Salto abrupto de entropia: {expected_entropy:.2f} -> {current_entropy:.2f} bits/byte.",
                    )
                )

    for filename in sorted(current_files.keys() - expected_files.keys()):
        alerts.append(
            build_alert(
                "UNEXPECTED_FILE",
                "MÉDIO",
                filename,
                "Novo arquivo não registrado no baseline detectado no sandbox.",
            )
        )

    if impacted_baseline_count >= MASS_MODIFICATION_THRESHOLD:
        alerts.append(
            build_alert(
                "MASS_MODIFICATION",
                "CRÍTICO",
                "lab_sandbox/",
                f"Alteração/remoção em massa detectada: {impacted_baseline_count} arquivos afetados na mesma janela.",
            )
        )

    return alerts


def persist_alerts(alerts: list[dict[str, str]]) -> None:
    """Registra alertas detectados em arquivo JSONL de auditoria."""
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    with ALERTS_LOG.open("a", encoding="utf-8") as handle:
        for alert in alerts:
            handle.write(json.dumps(alert, ensure_ascii=False) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Monitor de Integridade de Arquivos (FIM) para detecção Blue Team."
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Retorna código de saída 2 quando houver alertas detectados.",
    )
    args = parser.parse_args()

    print("=== Monitor de Integridade de Arquivos (FIM) ===\n")
    alerts = scan_integrity()

    if not alerts:
        print("Status: ÍNTEGRO (0 divergências em relação a logs/baseline_hashes.json)")
        return 0

    persist_alerts(alerts)
    print(f"Status: ALERTA ({len(alerts)} evento(s) anômalo(s) detectado(s))\n")
    for idx, alert in enumerate(alerts, start=1):
        print(
            f"[{idx}] [{alert['severity']}] {alert['rule']} ({alert['mitre_attack']}) "
            f"| Alvo: {alert['target']}"
        )
        print(f"    Detalhe: {alert['message']}")

    print("\nAlertas registrados em: logs/fim_alerts.log")
    return 2 if args.strict else 0


if __name__ == "__main__":
    raise SystemExit(main())
