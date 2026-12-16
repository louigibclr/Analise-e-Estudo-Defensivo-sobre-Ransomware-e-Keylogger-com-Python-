#!/usr/bin/env python3
"""Gerenciador de backup validado por SHA-256 e restauração limpa (estratégia 3-2-1)."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SANDBOX_DIR = REPO_ROOT / "lab_sandbox"
BACKUPS_DIR = REPO_ROOT / "backups"
SNAPSHOT_DIR = BACKUPS_DIR / "snapshot_validado"
MANIFEST_FILE = BACKUPS_DIR / "manifest_sha256.json"


def compute_sha256(file_path: Path) -> str:
    """Calcula o hash SHA-256 de um arquivo."""
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def create_backup() -> int:
    """Cria uma cópia validada dos arquivos atuais de lab_sandbox/ com manifesto SHA-256."""
    if not SANDBOX_DIR.exists():
        raise FileNotFoundError(
            "Diretório lab_sandbox/ não encontrado. Execute primeiro: python scripts/setup_lab_files.py"
        )

    if SNAPSHOT_DIR.exists():
        shutil.rmtree(SNAPSHOT_DIR)
    SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)

    manifest_files: dict[str, dict[str, object]] = {}
    for src in sorted(SANDBOX_DIR.iterdir()):
        if not src.is_file():
            continue
        dst = SNAPSHOT_DIR / src.name
        shutil.copy2(src, dst)
        manifest_files[src.name] = {
            "sha256": compute_sha256(dst),
            "size_bytes": dst.stat().st_size,
        }

    manifest = {
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_files": len(manifest_files),
        "files": manifest_files,
    }
    MANIFEST_FILE.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print("=== Backup Validado Criado ===")
    print(f"Arquivos copiados para backups/snapshot_validado/: {len(manifest_files)}")
    print("Manifesto salvo em: backups/manifest_sha256.json")
    return 0


def verify_backup(verbose: bool = True) -> bool:
    """Verifica a integridade de todos os arquivos no snapshot contra o manifesto."""
    if not MANIFEST_FILE.exists() or not SNAPSHOT_DIR.exists():
        if verbose:
            print("ERRO: Nenhum backup encontrado. Execute primeiro com --backup.")
        return False

    manifest = json.loads(MANIFEST_FILE.read_text(encoding="utf-8"))
    expected: dict[str, dict[str, object]] = manifest["files"]

    ok = True
    if verbose:
        print("=== Verificação de Integridade do Backup ===\n")

    for filename, meta in sorted(expected.items()):
        snap_file = SNAPSHOT_DIR / filename
        if not snap_file.exists():
            ok = False
            if verbose:
                print(f"[FALHA] {filename}: arquivo ausente no snapshot.")
            continue

        actual_hash = compute_sha256(snap_file)
        if actual_hash != meta["sha256"]:
            ok = False
            if verbose:
                print(f"[FALHA] {filename}: hash SHA-256 corrompido.")
        elif verbose:
            print(f"[OK]    {filename:<28} SHA-256: {actual_hash[:16]}...")

    if verbose:
        status = "ÍNTEGRO" if ok else "COMPROMETIDO"
        print(f"\nResultado da verificação do backup: {status}")
    return ok


def restore_backup() -> int:
    """Restaura lab_sandbox/ a partir do snapshot validado após checar o manifesto."""
    if not verify_backup(verbose=False):
        print("ERRO: Restauração abortada — o snapshot de backup falhou na verificação SHA-256.")
        return 1

    manifest = json.loads(MANIFEST_FILE.read_text(encoding="utf-8"))
    expected: dict[str, dict[str, object]] = manifest["files"]

    SANDBOX_DIR.mkdir(parents=True, exist_ok=True)

    removed_untracked = 0
    for item in list(SANDBOX_DIR.iterdir()):
        if item.is_file() and item.name not in expected:
            item.unlink()
            removed_untracked += 1

    restored_count = 0
    for filename, meta in sorted(expected.items()):
        src = SNAPSHOT_DIR / filename
        dst = SANDBOX_DIR / filename
        shutil.copy2(src, dst)
        if compute_sha256(dst) != meta["sha256"]:
            print(f"ERRO: Falha na validação pós-restauração para {filename}.")
            return 1
        restored_count += 1

    print("=== Restauração Limpa Concluída ===")
    print(f"Arquivos restaurados e validados por SHA-256: {restored_count}")
    print(f"Arquivos não rastreados removidos do sandbox: {removed_untracked}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Utilitário de snapshot, verificação e restauração limpa de backups."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--backup", action="store_true", help="Gera snapshot e manifesto SHA-256.")
    group.add_argument("--verify", action="store_true", help="Verifica integridade do snapshot.")
    group.add_argument("--restore", action="store_true", help="Restaura o sandbox após validar o backup.")
    args = parser.parse_args()

    if args.backup:
        return create_backup()
    if args.verify:
        return 0 if verify_backup(verbose=True) else 1
    return restore_backup()


if __name__ == "__main__":
    raise SystemExit(main())
