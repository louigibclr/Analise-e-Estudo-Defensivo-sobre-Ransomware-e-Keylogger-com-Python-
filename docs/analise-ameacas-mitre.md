# Análise Conceitual de Ameaças: Ransomware e Keylogger (MITRE ATT&CK e IoCs)

Este documento consolida o estudo técnico sobre a anatomia operacional de **ransomwares** e **keyloggers**, com foco em **observabilidade, mapeamento MITRE ATT&CK e identificação de Indicadores de Comprometimento (IoCs)** para equipes de defesa (*Blue Team*).

---

## 1. Anatomia Conceitual de um Ransomware

O **ransomware** é uma categoria de malware projetada para negar acesso a dados ou sistemas — tipicamente por meio de criptografia — exigindo pagamento para a suposta restauração. Em operações modernas (*double extortion*), também ocorre exfiltração prévia antes do impacto.

### Ciclo de Vida Típico (Visão Defensiva)
1. **Acesso Inicial (*Initial Access*):** anexos maliciosos em campanhas de phishing, exploração de serviços expostos ou credenciais comprometidas.
2. **Descoberta e Movimentação (*Discovery / Lateral Movement*):** mapeamento de unidades locais, compartilhamentos de rede (SMB) e servidores de backup.
3. **Inibição da Recuperação (*Inhibit System Recovery*):** execução de comandos para apagar cópias de sombra (*Shadow Copies*), catálogos de backup ou desativar modos de recuperação do sistema operacional.
4. **Impacto em Massa (*Data Encrypted for Impact*):** leitura sequencial de diretórios de usuário, substituição de conteúdo por blocos cifrados (gerando salto de **entropia de Shannon** para valores próximos de `7.5–8.0 bits/byte`) e renomeação em lote.
5. **Extorsão:** gravação de arquivos de instrução no sistema de arquivos informando o bloqueio.

---

## 2. Anatomia Conceitual de um Keylogger

O **keylogger** é um componente de *spyware* voltado à captura silenciosa de entradas de teclado, visando credenciais, tokens, mensagens e informações corporativas.

### Ciclo de Vida Típico (Visão Defensiva)
1. **Entrega e Execução:** geralmente embarcado em falsos instaladores, scripts disfarçados ou pós-exploração após comprometimento inicial.
2. **Persistência e Execução em Segundo Plano:** registro em chaves de inicialização automática (`Run`/`RunOnce`), tarefas agendadas ou execução sem janela visível de console (`pythonw.exe` / processos órfãos).
3. **Captura de Entradas (*Input Capture*):** no nível de sistema operacional, keyloggers baseados em software costumam registrar **ganchos globais de eventos** (APIs de acessibilidade/input como `SetWindowsHookEx` no Windows ou leitura de dispositivos `/dev/input` / X11/Wayland no Linux).
4. **Armazenamento Temporário (*Local Staging*):** gravação contínua ou em buffer para arquivos ocultos em diretórios temporários (`%TEMP%`, `%APPDATA%`, `/tmp`).
5. **Exfiltração (*Exfiltration*):** envio periódico dos registros coletados por canais como **SMTP** (portas `25/465/587`), webhooks HTTP/HTTPS ou APIs de mensageria.

---

## 3. Mapeamento no Framework MITRE ATT&CK

| Tática | Técnica / ID | Descrição no Contexto da Ameaça | Ponto de Observação Defensivo |
| --- | --- | --- | --- |
| **Initial Access** | Phishing (`T1566`) | Entrega via anexos ou links enganosos | Gateway de e-mail, logs de proxy e sandbox de anexos |
| **Persistence** | Registry Run Keys / Startup Folder (`T1547.001`) | Sobrevivência após reinicialização | Telemetria Sysmon (Event ID 12/13/14) e Autoruns |
| **Defense Evasion** | Obfuscated Files or Information (`T1027`) | Ofuscação de strings, empacotamento e payloads cifrados | Análise estática de entropia e inspeção de scripts (AMSI) |
| **Collection** | Input Capture: Keylogging (`T1056.001`) | Interceptação de teclas em espaço de usuário | Auditoria de APIs (`SetWindowsHookExW`) por binários não assinados |
| **Impact** | Inhibit System Recovery (`T1490`) | Exclusão de *Shadow Copies* e backups locais | Monitoramento de linha de comando (`vssadmin`, `wbadmin`, `bcdedit`) |
| **Impact** | Data Encrypted for Impact (`T1486`) | Criptografia rápida e em lote de arquivos | Monitor FIM (SHA-256 + entropia), canary files e heurística de I/O |
| **Exfiltration** | Exfiltration Over Alternative Protocol (`T1048.003`) | Envio de dados por SMTP ou protocolo não homologado | Logs de firewall de saída (egress) correlacionados por processo |

---

## 4. Indicadores de Comprometimento (IoCs) Comportamentais

Mais eficaz do que depender apenas de hashes estáticos (facilmente alterados por recompilação ou ofuscação) é monitorar **IoCs comportamentais**:

| Categoria | Indicador Observável | Ameaça Associada | Como o Repositório Simula a Detecção |
| --- | --- | --- | --- |
| **Sistema de Arquivos** | Salto abrupto de entropia (`< 5.0` → `>= 7.2 bits/byte`) | Ransomware | `scripts/fim_monitor.py` (`HIGH_ENTROPY_SPIKE`) |
| **Sistema de Arquivos** | Alteração/remoção de arquivos-isca (`_canary_*`) | Ransomware | `scripts/fim_monitor.py` (`CANARY_TRIGGERED`) |
| **Sistema de Arquivos** | Múltiplas modificações em segundos pelo mesmo processo | Ransomware | `scripts/fim_monitor.py` (`MASS_MODIFICATION`) e `siem_telemetry_analyzer.py` (`BT-RANSOM-001`) |
| **Processos** | Execução de `vssadmin delete shadows` ou similar | Ransomware | `siem_telemetry_analyzer.py` (`BT-RANSOM-002`) e `sigma_ransomware_indicators.yml` |
| **APIs / Sistema** | Binário não assinado registrando hook de teclado (`WH_KEYBOARD_LL`) | Keylogger | `siem_telemetry_analyzer.py` (`BT-KEYLOG-001`) |
| **Rede (Egress)** | Interpretador de script conectando na porta `587/465/25` | Keylogger / Exfiltração | `siem_telemetry_analyzer.py` (`BT-EXFIL-001`) e `sigma_keylogger_egress_smtp.yml` |
