# sec-audit-kit

Orquestrador CLI local, agnóstico de IDE, para auditoria híbrida de segurança de aplicações (AppSec).

Combina análise determinística executada em contêineres Docker isolados (detecção de segredos, vulnerabilidades em dependências e SAST) com análise semântica sob demanda guiada por prompts modulares e saída estruturada via JSON Schema.

---

## Como funciona

O `sec-audit-kit` opera em duas camadas complementares, gravando todos os artefatos da auditoria dentro da pasta `.security-audit/` no projeto-alvo:

1. **Camada Determinística (Docker isolado)**
   - **Gitleaks** (`zricethezav/gitleaks:v8.21.2`): busca segredos no código-fonte e histórico Git com montagem somente leitura (`:ro`), `--redact` e isolamento total de rede (`--network none`).
   - **OSV-Scanner** (`ghcr.io/google/osv-scanner:v1.9.1`): verifica vulnerabilidades conhecidas em dependências (lockfiles) com montagem somente leitura (`:ro`).
   - **Semgrep** (`semgrep/semgrep:1.99.0`): executa análise estática (SAST) com `--config=p/default`, montagem somente leitura (`:ro`) e telemetria desativada (`--metrics=off`).
   - Todas as imagens utilizam versões fixas (sem `:latest`).
   - O script `render-report.py` consolida os resultados em `audit-report.md` e `audit-report.html`.

2. **Camada Semântica (sob demanda)**
   - Nos perfis que habilitam IA (`use_ai: true`), o orquestrador gera o arquivo `.security-audit/ai-prompt-pack.md` concatenando os módulos de prompt definidos no perfil e o contrato `schemas/findings.schema.json`.
   - O pacote pode ser utilizado em qualquer IDE, CLI ou modelo de IA de sua preferência.
   - Os achados semânticos salvos em `.security-audit/findings.json` (conforme o schema) são incorporados ao relatório final ao re-executar a renderização.

---

## Perfis de Rigor

| Perfil | Scanners | Camada Semântica (IA) | Módulos de Prompt | Uso indicado |
| :--- | :--- | :--- | :--- | :--- |
| `L1-basico` | Gitleaks, OSV-Scanner | Não | — | Auditoria rápida 100% local |
| `L2-multiuser` | Gitleaks, OSV-Scanner, Semgrep | Sim | `00-core-epistemologia.md`, `mod-auth-rbac.md`, `mod-api-bola.md` | Sistemas multiusuário, APIs, Auth/RBAC e isolamento |
| `L3-critico` | Gitleaks, OSV-Scanner, Semgrep | Sim | `00-core-epistemologia.md`, `mod-auth-rbac.md`, `mod-business-logic.md` | Sistemas sensíveis, intranet e regras de negócio críticas |

---

## Pré-requisitos

- **Python 3.10+**
- **Docker** (daemon em execução e acessível pelo usuário)
- **Linux** ou **WSL**

---

## Instalação rápida

1. Clone o repositório:

```bash
git clone https://github.com/VilaDev/sec-audit-kit.git ~/projetos/sec-audit-kit
```

2. Adicione o alias global `sec-audit` no `~/.bashrc`:

```bash
echo 'alias sec-audit="python3 ~/projetos/sec-audit-kit/run-audit.py"' >> ~/.bashrc
source ~/.bashrc
```

3. Configure o `.gitignore_global` para evitar versionar relatórios e artefatos locais de auditoria nos projetos analisados:

```bash
echo '.security-audit/' >> ~/.gitignore_global
git config --global core.excludesfile ~/.gitignore_global
```

---

## Guia de uso

### Executar auditoria por perfil

Use `--target` para apontar para o projeto-alvo, `--profile` para definir o rigor e `--open` para abrir o relatório HTML automaticamente no navegador:

```bash
# Auditoria rápida local (L1)
sec-audit --target /caminho/do/projeto --profile L1-basico --open

# Auditoria para sistemas multiusuário e APIs (L2)
sec-audit --target /caminho/do/projeto --profile L2-multiuser --open

# Auditoria rigorosa para sistemas críticos (L3)
sec-audit --target /caminho/do/projeto --profile L3-critico --open
```

### Integrar achados semânticos (`findings.json`)

Nos perfis `L2-multiuser` e `L3-critico`:

1. Utilize o arquivo `.security-audit/ai-prompt-pack.md` gerado no projeto-alvo com a ferramenta de IA de sua escolha.
2. Salve a saída JSON estruturada em `.security-audit/findings.json` seguindo `schemas/findings.schema.json`.
3. Regenere os relatórios Markdown e HTML sem rodar os scanners novamente:

```bash
sec-audit --target /caminho/do/projeto --render-only --open
```

---

## Estrutura do repositório

```text
sec-audit-kit/
├── LICENSE
├── readme.md
├── run-audit.py                 # Orquestrador CLI principal
├── render-report.py             # Consolidador de relatórios (MD e HTML)
├── profiles/
│   ├── L1-basico.json
│   ├── L2-multiuser.json
│   └── L3-critico.json
├── prompts/
│   ├── 00-core-epistemologia.md
│   ├── mod-api-bola.md
│   ├── mod-auth-rbac.md
│   └── mod-business-logic.md
└── schemas/
    └── findings.schema.json     # Contrato JSON Schema para findings.json
```

---

## Aviso de Uso

Esta ferramenta possui caráter estritamente defensivo e deve ser utilizada apenas em projetos próprios ou mediante autorização explícita. O `sec-audit-kit` auxilia na identificação precoce de riscos e vulnerabilidades, mas **não substitui** testes de intrusão (pentest) ou auditorias profissionais de segurança.

---

## Licença

Distribuído sob a licença MIT. Consulte o arquivo [LICENSE](LICENSE) para mais detalhes.

```

3. Configure o `.gitignore_global` para evitar versionar relatórios e artefatos locais de auditoria nos projetos analisados:

```bash
echo '.security-audit/' >> ~/.gitignore_global
git config --global core.excludesfile ~/.gitignore_global
```

---

## Guia de uso

### Executar auditoria por perfil

Use `--target` para apontar para o projeto-alvo, `--profile` para definir o rigor e `--open` para abrir o relatório HTML automaticamente no navegador:

```bash
# Auditoria rápida local (L1)
sec-audit --target /caminho/do/projeto --profile L1-basico --open

# Auditoria para sistemas multiusuário e APIs (L2)
sec-audit --target /caminho/do/projeto --profile L2-multiuser --open

# Auditoria rigorosa para sistemas críticos (L3)
sec-audit --target /caminho/do/projeto --profile L3-critico --open
```

### Integrar achados semânticos (`findings.json`)

Nos perfis `L2-multiuser` e `L3-critico`:

1. Utilize o arquivo `.security-audit/ai-prompt-pack.md` gerado no projeto-alvo com a ferramenta de IA de sua escolha.
2. Salve a saída JSON estruturada em `.security-audit/findings.json` seguindo `schemas/findings.schema.json`.
3. Regenere os relatórios Markdown e HTML sem rodar os scanners novamente:

```bash
sec-audit --target /caminho/do/projeto --render-only --open
```

---

## Estrutura do repositório

```text
sec-audit-kit/
├── LICENSE
├── readme.md
├── run-audit.py                 # Orquestrador CLI principal
├── render-report.py             # Consolidador de relatórios (MD e HTML)
├── profiles/
│   ├── L1-basico.json
│   ├── L2-multiuser.json
│   └── L3-critico.json
├── prompts/
│   ├── 00-core-epistemologia.md
│   ├── mod-api-bola.md
│   ├── mod-auth-rbac.md
│   └── mod-business-logic.md
└── schemas/
    └── findings.schema.json     # Contrato JSON Schema para findings.json
```

---

## Aviso de Uso

Esta ferramenta possui caráter estritamente defensivo e deve ser utilizada apenas em projetos próprios ou mediante autorização explícita. O `sec-audit-kit` auxilia na identificação precoce de riscos e vulnerabilidades, mas **não substitui** testes de intrusão (pentest) ou auditorias profissionais de segurança.

---

## Licença

Distribuído sob a licença MIT. Consulte o arquivo [LICENSE](LICENSE) para mais detalhes.