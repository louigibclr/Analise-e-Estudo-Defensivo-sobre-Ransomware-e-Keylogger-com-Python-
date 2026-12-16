# Análise e Estudo Defensivo sobre Ransomware e Keylogger com Python (Blue Team)

![Python](https://img.shields.io/badge/Python-3.14%2B%20(Stdlib)-blue)
![Foco](https://img.shields.io/badge/Abordagem-Blue%20Team%20%26%20Detec%C3%A7%C3%A3o-success)
![Framework](https://img.shields.io/badge/Refer%C3%AAncia-MITRE%20ATT%26CK%20%7C%20Sigma-orange)

Projeto prático de cibersegurança voltado ao estudo conceitual e à **detecção defensiva (Blue Team)** de comportamentos associados a **ransomwares** e **keyloggers**, utilizando **Python (somente biblioteca padrão)** para monitoramento de integridade de arquivos (FIM), análise de entropia de Shannon, arquivos-isca (*canary files*), validação criptográfica de backups (estratégia 3-2-1) e correlação de telemetria SIEM com regras **Sigma**.

> **Escopo Ético e Abordagem Defensiva:** Seguindo a flexibilidade proposta no desafio educacional, este repositório adota integralmente uma perspectiva **defensiva e segura**: não implementa códigos ofensivos funcionais, captura real de teclas ou rotinas de sequestro/exfiltração de arquivos. O foco prático concentra-se em **como observar, detectar, conter e recuperar** sistemas diante desses padrões de ataque.

---

## Objetivos do Projeto

- Compreender o ciclo de vida operacional de **ransomwares** e **keyloggers** sem depender de artefatos maliciosos reais.
- Mapear táticas e técnicas relevantes no framework **MITRE ATT&CK** e identificar **Indicadores de Comprometimento (IoCs)** comportamentais e de rede.
- Desenvolver ferramentas práticas em **Python** para:
  - Criar arquivos fictícios de sandbox, arquivos-isca (*canary files*) e baseline SHA-256 + entropia;
  - Detectar alterações não autorizadas, saltos abruptos de entropia e modificações em massa (**FIM**);
  - Validar e restaurar snapshots limpos de backup com verificação SHA-256;
  - Correlacionar eventos sintéticos de endpoint e rede em um analisador de telemetria **SIEM**.
- Estruturar regras conceituais **Sigma** e documentar medidas de prevenção e resposta a incidentes.

---

## Arquitetura do Laboratório Defensivo

```mermaid
flowchart LR
    Sandbox["Sandbox Fictício (lab_sandbox/)"] -->|"setup_lab_files.py"| Baseline["Baseline SHA-256 + Entropia"]
    Baseline -->|"fim_monitor.py"| AlertasFIM["Detecção: Canary / Entropia / Massa"]
    Sandbox -->|"verify_backup_integrity.py --backup"| Backup["Snapshot Validado (SHA-256)"]
    Backup -->|"--restore"| Sandbox
    Telemetria["Telemetria Sintética (JSONL)"] -->|"siem_telemetry_analyzer.py"| SOC["Triagem SOC (T1486 / T1490 / T1056.001 / T1048.003)"]
```

---

## Estrutura do Repositório

```text
.
├── .gitignore
├── README.md
├── data/
│   └── sample_security_events.jsonl       # Eventos sintéticos de endpoint e rede para triagem SOC
├── detection_rules/
│   ├── sigma_keylogger_egress_smtp.yml    # Regra Sigma: saída SMTP por interpretadores de script
│   └── sigma_ransomware_indicators.yml    # Regra Sigma: remoção de Shadow Copies (T1490)
├── docs/
│   ├── analise-ameacas-mitre.md           # Anatomia das ameaças, MITRE ATT&CK e IoCs
│   └── reflexao-defesa-blue-team.md       # Antivírus/EDR, Firewall, Sandbox, Backup 3-2-1 e Fator Humano
└── scripts/
    ├── fim_monitor.py                     # Monitor de Integridade (SHA-256, entropia e canaries)
    ├── setup_lab_files.py                 # Gerador de arquivos fictícios e baseline inicial
    ├── siem_telemetry_analyzer.py         # Analisador de logs JSONL com 4 regras de correlação
    └── verify_backup_integrity.py         # Snapshot, verificação SHA-256 e restauração limpa
```

Links diretos:
- Análise de ameaças e MITRE ATT&CK: [docs/analise-ameacas-mitre.md](docs/analise-ameacas-mitre.md)
- Reflexão sobre defesa (Blue Team): [docs/reflexao-defesa-blue-team.md](docs/reflexao-defesa-blue-team.md)
- Regras Sigma: [detection_rules/sigma_ransomware_indicators.yml](detection_rules/sigma_ransomware_indicators.yml) e [detection_rules/sigma_keylogger_egress_smtp.yml](detection_rules/sigma_keylogger_egress_smtp.yml)
- Telemetria sintética: [data/sample_security_events.jsonl](data/sample_security_events.jsonl)

---

## Resumo Conceitual das Ameaças

| Ameaça | Mecanismo Principal | Principais Sinais de Detecção (IoCs) | Técnicas MITRE ATT&CK |
| --- | --- | --- | --- |
| **Ransomware** | Inibe recuperação do sistema e cifra arquivos em lote visando extorsão | Remoção de *Shadow Copies*, alteração em massa, disparo em *canary files* e salto de entropia (`>= 7.2 bits/byte`) | `T1490`, `T1486`, `T1566` |
| **Keylogger** | Intercepta eventos de teclado em segundo plano e exfiltra registros | Chamadas de hook global (`SetWindowsHookExW`) por binário não assinado e conexões SMTP por scripts (`25/465/587`) | `T1056.001`, `T1547.001`, `T1048.003` |

O detalhamento completo do ciclo de vida e dos indicadores está em [docs/analise-ameacas-mitre.md](docs/analise-ameacas-mitre.md).

---

## Ferramentas Defensivas em Python (Execução e Resultados)

Todos os scripts utilizam exclusivamente a **biblioteca padrão do Python 3** (sem dependências externas).

### 1. Preparação do Sandbox, Baseline e Backup Validado
```bash
python scripts/setup_lab_files.py
python scripts/verify_backup_integrity.py --backup
python scripts/verify_backup_integrity.py --verify
```

Saída observada na preparação da baseline (4 arquivos fictícios + 2 *canary files*):
```text
Arquivo                      Tipo         Bytes  Entropia  SHA-256 (prefixo)
------------------------------------------------------------------------------
_canary_backup.txt           Canary         184    5.1878  5603b1644f918610...
_canary_financeiro.txt       Canary         262    4.8817  4a76947634e4037a...
clientes_ficticios.csv       Amostra        288    4.6663  fd8482906269afa6...
config_app.json              Amostra        241    4.5680  7b0a7ff84a09fba1...
notas_reuniao.txt            Amostra        327    5.0567  2cb969e7bee09eda...
relatorio_vendas.txt         Amostra        362    5.2910  ef8765fe9f0e94c4...
```

### 2. Monitoramento de Integridade (FIM) diante de Alterações Anômalas
Ao validar uma simulação benigna de anomalia no sandbox (gravação de bytes aleatórios de alta entropia em `relatorio_vendas.txt`, alteração de `_canary_financeiro.txt` e criação de `nota_teste.txt`), o monitor detectou os 4 desvios e retornou código de saída `2` com `--strict`:

```bash
python scripts/fim_monitor.py --strict
```

```text
Status: ALERTA (4 evento(s) anômalo(s) detectado(s))

[1] [CRÍTICO] CANARY_TRIGGERED (T1486) | Alvo: _canary_financeiro.txt
    Detalhe: Arquivo-isca (canary) alterado fora do padrão autorizado.
[2] [ALTO] HASH_MISMATCH (T1486) | Alvo: relatorio_vendas.txt
    Detalhe: Hash SHA-256 divergente (esperado ef8765fe9f0e..., atual b3e5ea150687...).
[3] [ALTO] HIGH_ENTROPY_SPIKE (T1486) | Alvo: relatorio_vendas.txt
    Detalhe: Salto abrupto de entropia: 5.29 -> 7.95 bits/byte.
[4] [MÉDIO] UNEXPECTED_FILE (T1486) | Alvo: nota_teste.txt
    Detalhe: Novo arquivo não registrado no baseline detectado no sandbox.
```

### 3. Restauração Limpa a partir do Snapshot Validado
```bash
python scripts/verify_backup_integrity.py --restore
python scripts/fim_monitor.py --strict
```

```text
=== Restauração Limpa Concluída ===
Arquivos restaurados e validados por SHA-256: 6
Arquivos não rastreados removidos do sandbox: 1
=== Monitor de Integridade de Arquivos (FIM) ===

Status: ÍNTEGRO (0 divergências em relação a logs/baseline_hashes.json)
```

### 4. Analisador de Telemetria SIEM (`sample_security_events.jsonl`)
Correlaciona 14 eventos sintéticos (incluindo atividade legítima de navegador, editor de texto e cliente de e-mail `thunderbird.exe` sem falsos positivos) e sinaliza as 4 ocorrências maliciosas simuladas:

```bash
python scripts/siem_telemetry_analyzer.py
```

```text
Eventos analisados: 14
Alertas correlacionados: 4

[1] BT-KEYLOG-001 | Severidade: ALTO | Host: LAB-WIN11-01
    MITRE ATT&CK : T1056.001 (Input Capture: Keylogging)
[2] BT-EXFIL-001 | Severidade: ALTO | Host: LAB-WIN11-01
    MITRE ATT&CK : T1048.003 (Exfiltration Over Unencrypted Non-C2 Protocol)
[3] BT-RANSOM-002 | Severidade: CRÍTICO | Host: LAB-WIN11-01
    MITRE ATT&CK : T1490 (Inhibit System Recovery)
[4] BT-RANSOM-001 | Severidade: CRÍTICO | Host: LAB-WIN11-01
    MITRE ATT&CK : T1486 (Data Encrypted for Impact)
```

---

## Regras de Detecção (Sigma)

- [sigma_ransomware_indicators.yml](detection_rules/sigma_ransomware_indicators.yml): detecta execução de `vssadmin.exe`, `wbadmin.exe` e `bcdedit.exe` com parâmetros típicos de inibição de recuperação (`T1490`).
- [sigma_keylogger_egress_smtp.yml](detection_rules/sigma_keylogger_egress_smtp.yml): detecta conexões de saída em portas SMTP (`25`, `465`, `587`) originadas por interpretadores de script não homologados (`T1048.003` / `T1056.001`).

---

## Síntese da Reflexão sobre Defesa

A defesa efetiva contra ransomware e keyloggers exige camadas complementares (detalhadas em [docs/reflexao-defesa-blue-team.md](docs/reflexao-defesa-blue-team.md)):

| Camada de Defesa | Objetivo Principal | Controles-Chave |
| --- | --- | --- |
| **Antivírus / EDR** | Detectar comportamento anômalo em tempo real | Análise heurística/I/O, bloqueio de hooks não assinados, *Controlled Folder Access*, AMSI |
| **Firewall (Egress)** | Bloquear canais de comando e exfiltração | Restrição de saída nas portas `25/465/587` por processo, proxy DNS/TLS e segmentação SMB |
| **Sandboxing & Least Privilege** | Conter execução não confiável antes do impacto | Detonação isolada de anexos, AppLocker/WDAC e contas diárias sem privilégio administrativo |
| **Backup 3-2-1 Imutável** | Neutralizar extorsão por indisponibilidade | 3 cópias, 2 mídias, 1 offline/imutável + validação periódica de integridade e restauração |
| **Conscientização & MFA** | Reduzir sucesso da engenharia social | Treinamento contínuo contra phishing/macros, MFA (FIDO2/TOTP) e reporte rápido de incidentes |

---

## Referências Técnicas

- **MITRE ATT&CK:** `T1486`, `T1490`, `T1056.001`, `T1048.003`, `T1547.001`, `T1566` (`https://attack.mitre.org/`)
- **NIST SP 800-61 Rev. 2:** *Computer Security Incident Handling Guide*
- **CISA StopRansomware Guide:** recomendações de prevenção, backups imutáveis e resposta a incidentes
- **SigmaHQ:** especificação aberta de regras de detecção para SIEM
