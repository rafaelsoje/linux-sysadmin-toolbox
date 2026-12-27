# Linux Sysadmin & DevSecOps Toolbox

[ [English Version](README.md) ] • [ Português ]

[![CI](https://github.com/rafaelsoje/linux-sysadmin-toolbox/actions/workflows/ci.yml/badge.svg)](https://github.com/rafaelsoje/linux-sysadmin-toolbox/actions)
[![Release](https://img.shields.io/badge/Release-v1.1.0-blue.svg)](https://github.com/rafaelsoje/linux-sysadmin-toolbox/releases/latest)
[![Bash](https://img.shields.io/badge/Language-Bash%20%2F%20POSIX-4EAA25?logo=gnu-bash&logoColor=white)](https://www.gnu.org/software/bash/)
[![Python](https://img.shields.io/badge/Language-Python%203-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Linux](https://img.shields.io/badge/Platform-Linux%20%2F%20POSIX-FCC624?logo=linux&logoColor=black)](https://kernel.org/)
[![Security: Hardened](https://img.shields.io/badge/Security-HIDS%20%26%20WAF%20Hardened-red)](#4-seguranca-hardening--hids-security-hardening)
[![XERJ Corpus Hub Contributor](https://hub.xerj.org/contributors/rafaelsoje/badge.svg)](https://hub.xerj.org/contributors/rafaelsoje)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Conjunto modular de ferramentas de produção, scripts de automação, rotinas de contingência GFS, sistemas de detecção de intrusão baseados em host (HIDS) e automação de WAF/Fail2ban para administração de servidores Linux e VPS em alta disponibilidade.

> [!NOTE]
> **Reconhecimento da Comunidade & Ecossistema de IA:**  
> Este repositório foi selecionado e integrado ao [XERJ Corpus Hub](https://hub.xerj.org/contributors/rafaelsoje) oficial (+18.000 estrelas no GitHub) como implementação de referência de código aberto em automação com Shell/Python, hardening de Nginx, manutenção de Docker e detecção de intrusão baseada em host (HIDS) para agentes autônomos de programação. Consulte o perfil de contribuidor oficial em [hub.xerj.org/contributors/rafaelsoje](https://hub.xerj.org/contributors/rafaelsoje).

Desenvolvido por **[Rafael Soje](https://rafaelsoje.com)** — Administrador de Sistemas Linux e Especialista em Segurança da Informação & DevSecOps.

---

## Estrutura do Repositório

```text
linux-sysadmin-toolbox/
├── backup/
│   ├── backup-verify.sh                      # Verificador de idade e integridade SHA-256 de backups criptografados
│   ├── backup-hetzner-gfs.sh                 # Rotina de backup GFS com hash SHA-256 e sincronização Rclone
│   ├── backup-mysql.sh                       # Dump seguro de MySQL/MariaDB com gzip e retenção local
│   ├── backup-postgres.sh                    # Dump seguro de PostgreSQL/pg_dumpall com gzip e retenção local
│   └── rclone-dedupe.sh                      # Desduplicação automatizada em remotes Rclone
├── system/
│   ├── prune-releases.py                     # Limpeza de releases antigas mantendo a ativa + N recentes
│   ├── cross-healthcheck.sh                  # Healthcheck HTTP e systemd com alerta baseado em estado
│   ├── check-local-certs.sh                  # Auditoria local de expiração e segurança de certificados TLS/SSL
│   ├── create-swap.sh                        # Alocação de Swap com permissões 0600 e persistência no fstab
│   ├── docker-cleanup.sh                     # Manutenção e higienização do Docker com truncamento de logs
│   ├── sysinfo.sh                            # Diagnóstico consolidado de hardware, kernel, carga e rede
│   └── userinfo.sh                           # Auditoria de contas locais, diretório home, UID/GID e lastlog
├── network/
│   ├── update-cloudflare-realip.py           # Sincronização de faixas IPv4/IPv6 da Cloudflare no Nginx e UFW
│   └── tor-proxy-manager.sh                  # Gerenciador CLI de proxy SOCKS5 (Tor local)
├── security-hardening/
│   ├── config.example.env                    # Template seguro para credenciais de API e alertas
│   ├── setup-hids.sh                         # Instalador e inicializador automatizado da suíte HIDS
│   ├── docker-security-check.sh              # Auditor de segurança do daemon Docker e contêineres (CIS)
│   ├── kernel-sysctl-check.sh                # Auditor de parâmetros e hardening do kernel Linux (sysctl)
│   ├── ssh-hardening-check.sh                # Auditor de conformidade e hardening para OpenSSH (sshd_config)
│   ├── systemd-hardening-check.sh            # Auditor de exposição e sandboxing systemd (systemd-analyze security)
│   ├── waf-audit-logs.py                     # Auditor de rotas suspeitas 403/404/444 no Nginx
│   ├── check-modsecurity.py                  # Healthcheck e sondas WAF locais Nginx/ModSecurity
│   ├── update-owasp-crs.py                   # Atualizador assinado do OWASP CRS 4.25 LTS com rollback
│   ├── cert-expiry-check.sh                  # Verificador de expiração de certificados TLS (remoto/PEM)
│   ├── port-firewall-audit.sh                # Auditor de portas abertas e postura de firewall
│   ├── nginx-hardening.conf                  # Snippet de cabeçalhos e diretivas defensivas para Nginx
│   ├── cloudflare-waf-rules.json             # Regras customizadas exportadas do Cloudflare WAF
│   ├── update-abuseipdb-cloudflare.py        # Sincronizador diário de reputação AbuseIPDB -> Cloudflare WAF Lists
│   ├── f2b-nginx-cloudflare-block.py         # Bloqueio em camada dupla (Nginx RealIP map + Cloudflare Edge WAF)
│   ├── f2b-telegram-notify.py                # Alertas forenses via Telegram com análise de probes e força bruta SSH
│   └── hids/
│       ├── chat-telegram.sh                  # Script universal de alertas via Telegram Bot API
│       ├── monitorar-portas.sh               # Monitoramento com diff de portas abertas (críticas vs essenciais)
│       ├── monitorar-pacotes.sh              # Auditoria de pacotes instalados/removidos via dpkg
│       ├── arquivos-criticos-fim.sh          # File Integrity Monitoring (FIM) com hashes SHA-256 e exclusões
│       └── monitorar-bits-especiais.sh       # Detecção de novos binários com bits especiais SUID/SGID
├── systemd/
│   ├── backup-hetzner.service                # Unit systemd para rotina de backup
│   ├── backup-hetzner.timer                  # Agendamento diário do backup (03:00)
│   ├── abuseipdb-sync.service                # Unit systemd para sincronização com Cloudflare WAF
│   ├── abuseipdb-sync.timer                  # Agendamento diário de reputação (04:00)
│   └── rclone-mount.service                  # Unit para montagem de storage remoto via FUSE
├── LICENSE                                   # Licença MIT
├── SECURITY.md                               # Política de divulgação responsável de vulnerabilidades
├── README.md                                 # Documentação técnica em inglês (padrão)
└── README.pt-br.md                           # Documentação técnica em português
```

---

## Ferramentas e Guias de Uso

### 1. Backup & Recuperação de Desastres (`backup/`)

#### `backup-hetzner-gfs.sh`
Rotina de backup automatizada com verificação criptográfica de integridade por **hash SHA-256** e política de retenção **GFS (Grandfather-Father-Son)**:
* **Integridade Criptográfica**: Gera hash SHA-256 local antes do envio e valida diretamente contra a cópia remota no Rclone antes de expurgar arquivos temporários locais.
* **Política GFS**:
  * **Diário (Son)**: Mantido por 7 dias.
  * **Semanal (Father)**: Promovido aos domingos, retido por 30 dias.
  * **Mensal (Grandfather)**: Promovido no dia 01, retido por 180 dias.
  * **Anual**: Promovido no dia 01 de janeiro, retido por 2 anos.

```bash
chmod +x backup/backup-hetzner-gfs.sh
./backup/backup-hetzner-gfs.sh
```

#### `backup-mysql.sh`
Dump consistente de bancos MySQL/MariaDB sem credenciais expostas no código:
* Autenticação segura via `~/.my.cnf` (permissão `0600`) ou variáveis de ambiente (`MYSQL_USER`, `MYSQL_PWD`, `MYSQL_HOST`).
* Compactação `gzip -9` em pipeline sem overhead de arquivos temporários descompactados em disco.
* Rotação e expurgo automático de dumps locais com mais de *N* dias.

#### `backup-postgres.sh`
Dump consistente de bancos PostgreSQL ou cluster completo (`pg_dumpall`) sem credenciais expostas no código:
* Autenticação segura via `~/.pgpass` (permissão `0600`) ou variáveis de ambiente (`PGDATABASE`, `PGUSER`, `PGHOST`, `PGPORT`).
* Pipeline de compactação `gzip -9` em tempo real, sem overhead de arquivos intermediários descompactados.
* Limpeza e expurgo automático de dumps locais com mais de *N* dias.

```bash
# Backup de base específica:
PGDATABASE="minhadatabase" ./backup/backup-postgres.sh

# Backup completo do cluster (pg_dumpall):
./backup/backup-postgres.sh
```

---

### 2. Gerenciamento e Diagnóstico de Sistema (`system/`)

#### `create-swap.sh`
Criação automatizada de Swap File no Linux:
* Aloca com `fallocate` de alta performance ou fallback automático para `dd`.
* Aplica permissões restritas `0600` e formata com `mkswap`.
* Registra persistentemente em `/etc/fstab` com prevenção contra entradas duplicadas.

```bash
sudo ./system/create-swap.sh 4G /swapfile
```

#### `docker-cleanup.sh`
Manutenção e liberação periódica de espaço em disco no Docker:
* Expura containers parados, redes órfãs e imagens sem uso (*dangling*).
* Limpa cache de compilação (*BuildKit cache*).
* Trunca logs excessivos de containers (`*-json.log`) sem derrubar os serviços ativos.

```bash
# Execução padrão (limpeza com truncamento de logs > 50MB):
sudo ./system/docker-cleanup.sh

# Apenas verificar espaço recuperável sem alterar nada:
./system/docker-cleanup.sh --dry-run
```

#### `sysinfo.sh`
Relatório instantâneo de diagnóstico do servidor: Kernel, arquitetura, Uptime, Load Average, Cores da CPU, consumo consolidado de RAM/Swap, particionamento e interfaces de rede.

#### `userinfo.sh`
Audita contas locais no sistema para conformidade de privilégios (UID, GID, grupos, espaço em uso na home e último login via `lastlog`).

#### `check-local-certs.sh`
Auditor local de validade, expiração e integridade de certificados TLS/SSL X.509:
* Escaneia diretórios de serviços com suporte a symlinks: Let's Encrypt (`/etc/letsencrypt/live`), Nginx, Apache, HAProxy ou diretórios customizados via `--dir`.
* Inspeciona datas de validade, contagem regressiva de expiração, tamanho de chave pública (alerta RSA < 2048 bits), algoritmos de assinatura fracos (MD5/SHA-1) e dados de sujeito/emissor.
* Retorna código de saída diferente de zero para certificados expirados ou criptografia fraca, facilitando integração em cron e monitoramento.

```bash
# Execução padrão do auditor:
sudo ./system/check-local-certs.sh

# Diretório customizado e alerta para certificados com menos de 15 dias:
./system/check-local-certs.sh --dir /etc/nginx/ssl --warning-days=15
```

---

### 3. Rede e Anonimização (`network/`)

#### `tor-proxy-manager.sh`
Ativação e verificação de conectividade via rede Tor através do túnel SOCKS5 local (`127.0.0.1:9050`):
```bash
# Testar conectividade:
./network/tor-proxy-manager.sh status

# Exportar variáveis para a sessão atual do shell:
source ./network/tor-proxy-manager.sh on
```

---

### 4. Segurança, Hardening & HIDS (`security-hardening/`)

Módulo avançado de proteção perimetral, integração de WAF na borda e detecção de intrusão local:

#### `update-abuseipdb-cloudflare.py`
Sincroniza automaticamente a blacklist de reputação global do **AbuseIPDB** com as listas de regras customizadas do **Cloudflare WAF (IP Lists)**:
* Baixa até 10.000 IPs maliciosos com pontuação de abuso $\ge 90\%$.
* Tratamento automático de rate limits (HTTP 429) com parsing do cabeçalho `X-RateLimit-Reset`.
* Upload em lote via API v4 do Cloudflare com monitoramento da operação assíncrona.

#### `f2b-nginx-cloudflare-block.py`
Integração de resposta ativa do Fail2ban com bloqueio em camada dupla:
1. **Camada de Borda (Cloudflare WAF)**: Cria regra de bloqueio direto na API do Cloudflare, impedindo que o tráfego malicioso consuma largura de banda do VPS.
2. **Camada Local (Nginx RealIP)**: Mantém um mapa em memória (`blocked.map`) alimentado pelo Fail2ban para descartar conexões instantaneamente com HTTP 444.

#### `f2b-telegram-notify.py`
Notificador de incidentes de segurança com extração forense:
* Analisa logs do Nginx para extrair os exatos payloads/rotas sensíveis sondadas (`.env`, `.git`, AWS, ModSecurity 403).
* Analisa o journal do `sshd` para listar quais nomes de usuários foram tentados no ataque de força bruta.
* Emite alertas imediatos no Telegram com nível de severidade e tempo de banimento.

#### Regras de Borda do Cloudflare WAF (`cloudflare-waf-rules.json`)
Definições exportadas das regras personalizadas de proteção em borda (Cloudflare WAF Custom Rules):
1. **`Block by IP Lists: malicious_ips`**: Bloqueio ativo alimentado dinamicamente pelo script `update-abuseipdb-cloudflare.py`.
2. **`Bots e Crawlers de Ferramentas de Pentest / Scanner`**: Bloqueio de User-Agents maliciosos (Nikto, Nmap, SQLmap, Acunetix, WPScan, Dirbuster, Scrapy, etc.).
3. **`Acesso a Arquivos e Diretórios Críticos`**: Bloqueio perimetral de requisições a `.env`, `.git`, `.yaml`, `.sql`, backups (`.bak`, `.tar.gz`), `/actuator`, `phpmyadmin` e painéis administrativos.
4. **`Transversal Path | XSS | SQLi | Wrappers SSRF | Command Injection`**: Interceptação em camada de borda contra Path Traversal (`../`, URL encoded `%2e%2e%2f`), SQL Injection (`union select`, `sleep()`), XSS (`<script>`), PHP stream wrappers (`php://`, `gopher://`) e Command Injection (`;id`, `;cat`, `;bash`).


#### `nginx-hardening.conf`
Snippet modular para inclusão em servidores Nginx de produção:
* Ativação de cabeçalhos de segurança: HSTS (`max-age=31536000`), X-Frame-Options, X-Content-Type-Options e Permissions-Policy.
* Ocultação de versão do Nginx (`server_tokens off`).
* Bloqueio silencioso (HTTP 444) contra download de arquivos ocultos (`.env`, `.git`) e backups (`.sql`, `.bak`, `.tar.gz`).
* Buffers dimensionados para mitigação de ataques de exaustão e Slowloris.

#### `setup-hids.sh`
Instalador interativo da suíte HIDS:
* Cria estrutura de diretórios e arquivos de configuração.
* Gera baselines criptográficos iniciais do host em `/home/$USER/.hids/logs/`.
* Exibe instruções prontas para agendamento no `cron` ou `systemd`.

```bash
./security-hardening/setup-hids.sh
```

#### `ssh-hardening-check.sh`
Auditor defensivo de conformidade e hardening para o servidor **OpenSSH** (`sshd_config`), baseado em recomendações do CIS Benchmarks e NIST SP 800-128:
* **Inspeção Inteligente**: Opera via engine nativa do OpenSSH (`sshd -T`) quando executado com privilégios adequados ou via parsing recursivo de arquivos e diretivas `Include` (`sshd_config.d/*.conf`).
* **Diretivas Auditadas**:
  * Autenticação de Root (`PermitRootLogin no`)
  * Autenticação por Chaves vs Senhas (`PasswordAuthentication no`, `PubkeyAuthentication yes`)
  * Rejeição de Senhas Vazias (`PermitEmptyPasswords no`)
  * Limite de Tentativas contra Força Bruta (`MaxAuthTries 3`)
  * Desativação de Repasse Gráfico e Sockets (`X11Forwarding no`, `AllowAgentForwarding no`)
  * Prevenção de Sessões Zumbis por Inatividade (`ClientAliveInterval`, `ClientAliveCountMax`)
  * Bloqueio de Métodos Legados (`HostbasedAuthentication no`, `IgnoreRhosts yes`)
  * Verificação de Cifras e Algoritmos Obsoletos (3DES, Arcfour, Blowfish, MD5, DH-Group1)
* **Diagnóstico e Relatório**:
  * Atribuição de pontuação técnica (0 a 100) e nota de conformidade (A+, A, B, C, D, F).
  * Lista priorizada de ações recomendadas de remediação.
  * Suporte a teste de arquivos de configuração arbitrários (`-c`) e modo sem cores (`--no-color`).

```bash
# Executar auditoria na configuração padrão do sistema:
./security-hardening/ssh-hardening-check.sh

# Auditar arquivo de configuração customizado ou backup:
./security-hardening/ssh-hardening-check.sh -c /etc/ssh/sshd_config
```

#### `kernel-sysctl-check.sh`
Auditor defensivo de parâmetros do kernel Linux (`sysctl` / `/proc/sys/`), baseado nos benchmarks do CIS (Center for Internet Security), NIST SP 800-128 e CISOfy Lynis:
* **Domínios Auditados**:
  * **Defesa de Rede IPv4**: Filtro de caminho reverso estrito (`rp_filter` anti-spoofing), mitigação de SYN Flood (`tcp_syncookies`), bloqueio de ICMP Redirects, rejeição de Source Routing, bloqueio de ping em broadcast e log de pacotes marcianos.
  * **Defesa de Rede IPv6**: Bloqueio de ICMPv6 Redirects e desativação de Source Route.
  * **Sistema de Arquivos & Proteção contra Exploits**: Mitigações de race conditions de hardlinks e symlinks em `/tmp` (`protected_hardlinks`, `protected_symlinks`), restrições de FIFOs e prevenção contra vazamento de memória em core dumps (`suid_dumpable = 0`).
  * **Integridade do Kernel & Memória**: ASLR completo (`randomize_va_space = 2`), ocultação de ponteiros de kernel em `/proc/kallsyms` (`kptr_restrict = 2`), restrição de logs do `dmesg` (`dmesg_restrict = 1`) e bloqueio de eBPF por usuários sem privilégio.
* **Automação de Configuração**:
  * Gera arquivo pronto para implantação em `/etc/sysctl.d/99-sysctl-hardening.conf` (`--generate-conf`).
  * Aplicação direta em tempo de execução via `sysctl -w` (`--apply`, requer root).

```bash
# Executar auditoria de parâmetros do kernel:
./security-hardening/kernel-sysctl-check.sh

# Gerar arquivo de hardening pronto para implantação:
./security-hardening/kernel-sysctl-check.sh --generate-conf /etc/sysctl.d/99-sysctl-hardening.conf
```

#### `docker-security-check.sh`
Auditor defensivo de segurança e conformidade do daemon Docker e contêineres, alinhado ao **CIS Docker Benchmark**:
* Audita permissões do socket UNIX do Docker (`/var/run/docker.sock`) e diretórios de configuração (`/etc/docker`).
* Inspeciona diretivas de hardening no `daemon.json`: `live-restore`, `icc` (isolamento de comunicação inter-contêineres), `no-new-privileges`, `userns-remap` e drivers de logging.
* Examina contêineres em execução identificando anti-padrões de segurança: flags `--privileged`, `--net=host` (compartilhamento direto da rede do host) e `--pid=host` (exposição da tabela de processos do host).
* Emite pontuação técnica consolidada e percentual de conformidade.

```bash
# Auditoria no daemon Docker local e contêineres ativos:
sudo ./security-hardening/docker-security-check.sh

# Execução sem cores ANSI:
./security-hardening/docker-security-check.sh --no-color
```

#### HIDS (Host-Based Intrusion Detection System - `security-hardening/hids/`)
* **`monitorar-portas.sh`**: Monitoramento contínuo das portas em escuta (`ss -tunlp`). Emite alerta imediato caso portas críticas (21, 23, 25, 8080) sejam abertas ou portas vitais (22, 443) fiquem indisponíveis.
* **`monitorar-pacotes.sh`**: Auditoria do gerenciador de pacotes (`dpkg`), alertando sobre instalação ou remoção inadvertida de softwares e binários.
* **`arquivos-criticos-fim.sh`**: **File Integrity Monitoring (FIM)** baseado em checksums SHA-256 de diretórios sensíveis (`/etc/nginx`, `/etc/ssh`, etc.), detectando injeção de web shells, backdoors ou adulterações de configuração.
* **`monitorar-bits-especiais.sh`**: Rastreia binários com permissões especiais `SUID` (4000) e `SGID` (2000), identificando potenciais vetores de escalada de privilégios.

---

### 5. Automação via Systemd (`systemd/`)

Arquivos de unidade prontos para produção:
* **`backup-hetzner.service` / `.timer`**: Executa a rotina GFS diariamente às 03:00.
* **`abuseipdb-sync.service` / `.timer`**: Atualiza a lista do Cloudflare WAF diariamente às 04:00.
* **`rclone-mount.service`**: Montagem persistente de volumes em nuvem com cache VFS.

```bash
# Exemplo de ativação de timer:
sudo cp systemd/abuseipdb-sync.* /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now abuseipdb-sync.timer
```

---

## Segurança e Boas Práticas

* **Zero Hardcoded Secrets**: Nenhuma credencial, token do Telegram ou chave de API reside no código. Todas as configurações utilizam variáveis de ambiente ou arquivos `config.env` protegidos com permissão `0600`.
* **POSIX / Bash Safe Mode**: Todos os scripts utilizam `set -euo pipefail` para interrupção imediata em caso de falha em pipes ou variáveis não declaradas.
* **Defesa em Profundidade**: Proteção combinando borda (Cloudflare), WAF aplicacional (ModSecurity / Nginx) e monitoramento de integridade do host (HIDS).

---

## Autor

**Rafael Soje**
* **Website Oficial**: [rafaelsoje.com](https://rafaelsoje.com)
* **GitHub**: [@rafaelsoje](https://github.com/rafaelsoje)
* **Especialidade**: Linux System Administration, DevSecOps, Segurança da Informação e Arquitetura Web.
