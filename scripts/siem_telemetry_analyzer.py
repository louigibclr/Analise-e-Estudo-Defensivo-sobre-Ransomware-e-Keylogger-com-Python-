#!/usr/bin/env python3
"""Analisador de telemetria SIEM (JSONL) para correlação de regras Blue Team."""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_EVENTS_FILE = REPO_ROOT / "data" / "sample_security_events.jsonl"

SMTP_PORTS = {25, 465, 587}
AUTHORIZED_MAIL_CLIENTS = {"thunderbird.exe", "outlook.exe"}
HIGH_ENTROPY_THRESHOLD = 7.2
MASS_FILE_OPS_THRESHOLD = 4
BURST_WINDOW = timedelta(seconds=30)
SHADOW_DELETE_KEYWORDS = ("vssadmin", "delete shadows", "wbadmin", "bcdedit")


def parse_timestamp(raw: str) -> datetime:
    """Converte timestamp ISO-8601 UTC para datetime."""
    return datetime.fromisoformat(raw.replace("Z", "+00:00"))


def load_events(events_path: Path) -> list[dict[str, object]]:
    """Carrega eventos JSONL de telemetria."""
    if not events_path.exists():
        raise FileNotFoundError(f"Arquivo de telemetria não encontrado: {events_path}")

    events: list[dict[str, object]] = []
    for line in events_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            events.append(json.loads(line))
    return events


def analyze_events(events: list[dict[str, object]]) -> list[dict[str, str]]:
    """Executa regras de correlação sobre eventos de endpoint e rede."""
    findings: list[dict[str, str]] = []

    suspicious_file_ops: dict[str, list[tuple[datetime, str, float]]] = defaultdict(list)
    smtp_connections: dict[tuple[str, str, int], int] = defaultdict(int)

    for event in events:
        ts = parse_timestamp(str(event["timestamp"]))
        host = str(event.get("host", "desconhecido"))
        event_type = str(event.get("event_type", ""))
        process = str(event.get("process", "")).lower()
        details = event.get("details", {})
        if not isinstance(details, dict):
            details = {}

        # Regra BT-RANSOM-001: rajada de escrita/renomeação com alta entropia
        if event_type in {"file_modify", "file_rename"}:
            entropy = float(details.get("entropy", 0.0))
            path = str(details.get("path", ""))
            if entropy >= HIGH_ENTROPY_THRESHOLD:
                suspicious_file_ops[process].append((ts, path, entropy))

        # Regra BT-RANSOM-002: tentativa de remoção de cópias de sombra (Shadow Copies)
        if event_type == "process_create":
            cmdline = str(details.get("command_line", "")).lower()
            if any(token in cmdline for token in SHADOW_DELETE_KEYWORDS) and (
                "delete" in cmdline or "recoveryenabled no" in cmdline
            ):
                findings.append(
                    {
                        "rule_id": "BT-RANSOM-002",
                        "severity": "CRÍTICO",
                        "mitre": "T1490 (Inhibit System Recovery)",
                        "host": host,
                        "summary": f"Comando de inibição de recuperação detectado via {process}: '{details.get('command_line')}'",
                        "action": "Isolar endpoint na rede, encerrar árvore de processos e validar integridade de backups offline.",
                    }
                )

        # Regra BT-KEYLOG-001: hook de teclado por binário sem assinatura
        if event_type == "api_audit":
            api_name = str(details.get("api", ""))
            hook_type = str(details.get("hook_type", ""))
            signed = bool(details.get("signed", True))
            if api_name == "SetWindowsHookExW" and "KEYBOARD" in hook_type.upper() and not signed:
                findings.append(
                    {
                        "rule_id": "BT-KEYLOG-001",
                        "severity": "ALTO",
                        "mitre": "T1056.001 (Input Capture: Keylogging)",
                        "host": host,
                        "summary": f"Processo não assinado '{process}' registrou hook global de teclado ({api_name} / {hook_type}).",
                        "action": "Bloquear execução via EDR/AppLocker, coletar amostra para sandbox e revogar sessões/credenciais do usuário.",
                    }
                )

        # Regra BT-EXFIL-001: saída SMTP por processo não autorizado
        if event_type == "network_connect":
            dest_port = int(details.get("dest_port", 0))
            dest_ip = str(details.get("dest_ip", ""))
            if dest_port in SMTP_PORTS and process not in AUTHORIZED_MAIL_CLIENTS:
                smtp_connections[(host, process, dest_port)] += 1
                if smtp_connections[(host, process, dest_port)] == 1:
                    findings.append(
                        {
                            "rule_id": "BT-EXFIL-001",
                            "severity": "ALTO",
                            "mitre": "T1048.003 (Exfiltration Over Unencrypted Non-C2 Protocol)",
                            "host": host,
                            "summary": f"Processo não autorizado '{process}' iniciou conexão SMTP externa ({dest_ip}:{dest_port}).",
                            "action": "Bloquear tráfego de saída nas portas 25/465/587 no firewall para binários não homologados.",
                        }
                    )

    for process, ops in suspicious_file_ops.items():
        ops.sort(key=lambda item: item[0])
        if len(ops) >= MASS_FILE_OPS_THRESHOLD and (ops[-1][0] - ops[0][0]) <= BURST_WINDOW:
            max_entropy = max(item[2] for item in ops)
            findings.append(
                {
                    "rule_id": "BT-RANSOM-001",
                    "severity": "CRÍTICO",
                    "mitre": "T1486 (Data Encrypted for Impact)",
                    "host": str(events[0].get("host", "LAB-WIN11-01")),
                    "summary": (
                        f"Processo '{process}' realizou {len(ops)} operações em massa com alta entropia "
                        f"(máx. {max_entropy:.2f} bits/byte) em {(ops[-1][0] - ops[0][0]).seconds}s."
                    ),
                    "action": "Acionar contenção imediata do host (EDR), preservar memória/logs e restaurar via snapshot validado.",
                }
            )

    return findings


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Analisador defensivo de telemetria SIEM em formato JSONL."
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=DEFAULT_EVENTS_FILE,
        help="Caminho para o arquivo .jsonl de eventos.",
    )
    args = parser.parse_args()

    events = load_events(args.input)
    findings = analyze_events(events)

    print("=== Relatório de Triagem SOC / Telemetria SIEM ===\n")
    print(f"Eventos analisados: {len(events)}")
    print(f"Alertas correlacionados: {len(findings)}\n")

    for idx, finding in enumerate(findings, start=1):
        print(f"[{idx}] {finding['rule_id']} | Severidade: {finding['severity']} | Host: {finding['host']}")
        print(f"    MITRE ATT&CK : {finding['mitre']}")
        print(f"    Ocorrência   : {finding['summary']}")
        print(f"    Contenção    : {finding['action']}\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
