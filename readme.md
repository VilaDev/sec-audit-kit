# sec-audit-kit

Kit local e modular para auditoria defensiva de segurança de software, projetado para ser **independente de IDE** e escalável para diferentes tipos de projetos (de landing pages e trabalhos acadêmicos a sistemas multiusuário e intranets críticas).

A arquitetura prioriza **ferramentas determinísticas (scanners locais)** para varredura exaustiva e reserva o uso de **IA (LLMs)** apenas para análise semântica sob demanda (controle de acesso, lógica de negócio e encadeamento de falhas).

---

## Fase Atual do Projeto

**Status:** `Fase 1 — Estrutura Base e Orquestrador CLI`

- [x] Estrutura de diretórios e controle de versão (`.gitignore` seguro)
- [x] Núcleo de rigor e epistemologia (`00-core-epistemologia.md`)
- [x] Definição dos perfis de auditoria (`L1-basico`, `L2-multiuser`, `L3-critico`)
- [x] Orquestrador inicial (`run-audit.py`)
- [ ] **Fase 2:** Integração de scanners locais isolados via Docker (`gitleaks`, `osv-scanner`, `semgrep`)
- [ ] **Fase 3:** Módulos de prompt por domínio (Auth/RBAC, API/BOLA, Lógica de Negócio)
- [ ] **Fase 4:** Gerador determinístico de relatórios (`render-report.py` -> Markdown/HTML/PDF)

---

## Perfis de Auditoria

| Perfil | Indicação | Scanners Locais | Uso de IA |
| :--- | :--- | :--- | :--- |
| **`L1-basico`** | Landing pages, scripts, projetos acadêmicos | `gitleaks`, `osv-scanner` | Não |
| **`L2-multiuser`** | Apps web/mobile, APIs e SaaS | `gitleaks`, `osv-scanner`, `semgrep` | Sim (sob demanda) |
| **`L3-critico`** | Sistemas institucionais e intranets sensíveis | `gitleaks`, `osv-scanner`, `semgrep` (offline) | Opcional e isolado |

---

## Manual de Uso

### Pré-requisitos
* Ambiente Linux ou Windows com **WSL 2 (Ubuntu)**
* **Python 3.10+** instalado

### Como executar
No terminal, dentro da pasta `sec-audit-kit`, execute o orquestrador apontando para o caminho do projeto que deseja auditar e escolhendo o perfil adequado:

```bash
python3 run-audit.py --target /caminho/do/projeto-alvo --profile L1-basico