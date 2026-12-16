# Reflexão sobre Defesa e Estratégia Blue Team

A compreensão do funcionamento de **ransomwares** e **keyloggers** evidencia que nenhuma ferramenta isolada garante proteção absoluta. A abordagem recomendada pelas melhores práticas de segurança é a **Defesa em Profundidade (*Defense in Depth*)**, combinando controles técnicos de prevenção, detecção comportamental, isolamento e resposta humana.

---

## 1. Antivírus de Nova Geração (NGAV) e EDR

- **Limitação das assinaturas tradicionais:** antivírus baseados apenas em hash estático falham diante de scripts simples em Python ou binários reempacotados com assinatura inédita.
- **Detecção comportamental e heurística (EDR):** soluções modernas monitoram sequências de comportamento em tempo real — como criação de hooks globais de teclado (`SetWindowsHookExW`), execução de `vssadmin delete shadows` ou alta taxa de escrita/renomeação com aumento de entropia.
- **Acesso Controlado a Pastas (*Controlled Folder Access*):** bloqueia que processos desconhecidos modifiquem documentos do usuário, neutralizando ataques de alteração em massa logo nos primeiros arquivos (ou nos arquivos-isca/*canaries*).
- **AMSI (*Antimalware Scan Interface*):** permite inspeção de scripts carregados em memória antes da execução completa.

---

## 2. Firewall e Filtragem de Tráfego de Saída (*Egress Filtering*)

Grande parte dos administradores configura firewall apenas para bloquear conexões **de entrada**, deixando o tráfego **de saída** irrestrito — exatamente o que facilita a exfiltração de keyloggers por e-mail (SMTP) ou APIs externas.

- **Restrição por aplicação e porta:** bloquear conexões diretas de saída nas portas **25, 465 e 587 (SMTP)** para qualquer binário que não seja um cliente de e-mail homologado ou servidor de relay interno.
- **Inspeção DNS e Proxy Corporativo:** registrar e filtrar domínios recém-criados, conexões diretas por IP sem resolução DNS prévia e picos periódicos (*beaconing*) de upload.
- **Microsegmentação:** limitar o acesso lateral via SMB (portas 139/445) entre estações de trabalho para conter a propagação de ransomwares na rede interna.

---

## 3. Sandboxing e Princípio do Menor Privilégio

- **Sandboxing de anexos e executáveis:** abrir arquivos recebidos por fontes externas em ambientes isolados (VMs descartáveis, Windows Sandbox ou serviços de detonação automatizada) permite observar chamadas de sistema e tentativas de conexão antes do contato com dados reais.
- **Listas de Permissão de Aplicações (*AppLocker / WDAC*):** impedir a execução de binários não assinados e interpretadores de script a partir de diretórios graváveis pelo usuário (`%TEMP%`, `%APPDATA%`, `Downloads`).
- **Menor Privilégio (*Least Privilege*):** operar contas do dia a dia sem privilégios administrativos impede que um malware desabilite serviços de proteção, limpe logs de auditoria ou remova cópias de sombra do sistema.

---

## 4. Estratégia de Backup 3-2-1 Imutável e Validação de Restauração

Contra ransomwares, o **backup íntegro e isolado** é a última linha de defesa capaz de eliminar o poder de extorsão:

- **3 cópias dos dados**, em **2 mídias diferentes**, mantendo **1 cópia fora do ambiente/offline ou imutável (*air-gapped / WORM*)** — pois backups montados diretamente via rede compartilhada costumam ser cifrados junto com os arquivos originais.
- **Validação criptográfica contínua:** verificar periodicamente hashes SHA-256 do snapshot (como demonstrado em [verify_backup_integrity.py](../scripts/verify_backup_integrity.py)) garante que a restauração não reintroduzirá dados já corrompidos.
- **Testes periódicos de restauração:** um backup não testado não pode ser considerado confiável em um incidente real.

---

## 5. Conscientização do Usuário (Fator Humano)

A maioria dos incidentes envolvendo keyloggers e ransomwares começa com engenharia social — anexos com extensão dupla (`fatura.pdf.exe`), macros maliciosas ou links de phishing:

- **Treinamentos e simulações contínuas:** capacitar usuários a desconfiar de urgências financeiras, remetentes externos e solicitações de habilitação de macros/conteúdo ativo.
- **Autenticação Multifator (MFA):** mesmo que um keylogger capture senha de usuário, o MFA (especialmente baseado em FIDO2/TOTP) reduz drasticamente o impacto do comprometimento da credencial.
- **Cultura de reporte imediato:** incentivar a comunicação rápida ao time de TI/SOC ao notar lentidão anômala, telas suspeitas ou cliques acidentais, sem punição ao colaborador.

---

## 6. Playbook Resumido de Resposta a Incidentes (NIST SP 800-61)

| Fase | Ações Práticas Diante de Alerta FIM / SIEM |
| --- | --- |
| **1. Preparação** | Manter baseline de arquivos críticos (`setup_lab_files.py`), canaries, regras Sigma/SIEM e backups offline testados (`--backup` / `--verify`). |
| **2. Detecção e Análise** | Correlacionar alertas do monitor de integridade (`fim_monitor.py`) com telemetria de processos e rede (`siem_telemetry_analyzer.py`). |
| **3. Contenção** | Isolar o endpoint da rede imediatamente (EDR/switch), bloquear IPs/portas de exfiltração no firewall e suspender sessões do usuário afetado. |
| **4. Erradicação e Recuperação** | Identificar o vetor inicial, remover persistência, rotacionar todas as credenciais potencialmente expostas e restaurar arquivos via snapshot validado (`--restore`). |
| **5. Lições Aprendidas** | Atualizar regras de detecção, corrigir falhas de permissão/egress e reforçar treinamentos da equipe. |
