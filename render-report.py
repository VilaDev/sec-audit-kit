import argparse
import json
from datetime import datetime
from pathlib import Path


def read_json_safe(file_path: Path):
    if not file_path.exists():
        return None
    content = file_path.read_text(encoding="utf-8").strip()
    if not content:
        return []
    return json.loads(content)


def extract_fixed_versions(vuln: dict) -> str:
    fixed = set()
    for affected in vuln.get("affected") or []:
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                if "fixed" in event:
                    fixed.add(event["fixed"])
    return ", ".join(sorted(fixed)) if fixed else "Verificar advisory"


def build_gitleaks_section(audit_dir: Path) -> tuple[str, str, int]:
    data = read_json_safe(audit_dir / "gitleaks.json")

    if data is None:
        return "Não executado", "_Scanner não executado nesta auditoria._\n", 0
    if not data:
        return "Limpo", "Nenhum segredo detectado no código ou no histórico Git.\n", 0

    lines = [
        "| Regra | Arquivo : Linha | Commit | Descrição |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for item in data:
        rule = item.get("RuleID", "-")
        file_path = item.get("File", "-")
        line = item.get("StartLine", "-")
        commit = (item.get("Commit") or "working tree")[:8]
        desc = item.get("Description", "-").replace("|", "/")
        lines.append(f"| `{rule}` | `{file_path}:{line}` | `{commit}` | {desc} |")

    lines.append(
        "\n> **Ação recomendada:** Verifique se é um dado fictício (falso positivo) ou uma chave real. "
        "Se for real, **revogue/rotacione a chave imediatamente** antes de limpar o código ou histórico.\n"
    )
    return "ALERTA", "\n".join(lines), len(data)


def build_osv_section(audit_dir: Path) -> tuple[str, str, int]:
    data = read_json_safe(audit_dir / "osv-scanner.json")

    if data is None:
        return "Não executado", "_Scanner não executado ou nenhum lockfile encontrado._\n", 0

    results = data.get("results") or []
    if not results:
        return "Limpo", "Nenhuma vulnerabilidade conhecida encontrada nas dependências.\n", 0

    lines = []
    total_vulns = 0

    for res in results:
        source_path = res.get("source", {}).get("path", "Desconhecido").replace("/target/", "")
        lines.append(f"### Arquivo: `{source_path}`\n")
        lines.append("| Pacote | Versão Atual | ID da Vulnerabilidade | Correção Disponível | Resumo |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")

        for pkg_entry in res.get("packages") or []:
            pkg = pkg_entry.get("package", {})
            pkg_name = pkg.get("name", "-")
            pkg_ver = pkg.get("version", "-")

            for vuln in pkg_entry.get("vulnerabilities") or []:
                total_vulns += 1
                vid = vuln.get("id", "-")
                aliases = vuln.get("aliases") or []
                cve = next((a for a in aliases if a.startswith("CVE-")), None)
                id_display = f"`{vid}` ({cve})" if cve and cve != vid else f"`{vid}`"
                fixed_ver = extract_fixed_versions(vuln)
                summary = (vuln.get("summary") or "Sem resumo disponível").replace("|", "/")
                if len(summary) > 90:
                    summary = summary[:87] + "..."

                lines.append(f"| `{pkg_name}` | `{pkg_ver}` | {id_display} | `{fixed_ver}` | {summary} |")

        lines.append("")

    if total_vulns == 0:
        return "Limpo", "Nenhuma vulnerabilidade conhecida encontrada nas dependências.\n", 0

    lines.append(
        "> **Ação recomendada:** Avalie primeiro os pacotes usados em produção (dependências diretas). "
        "Atualize para a versão corrigida e rode os testes do projeto.\n"
    )
    return "ALERTA", "\n".join(lines), total_vulns


def build_semgrep_section(audit_dir: Path) -> tuple[str, str, int]:
    data = read_json_safe(audit_dir / "semgrep.json")

    if data is None:
        return "Não executado", "_Scanner não executado neste perfil (disponível em L2 e L3)._\n", 0

    results = data.get("results") or []
    if not results:
        return "Limpo", "Nenhum padrão inseguro de código detectado.\n", 0

    lines = [
        "| Severidade | Regra | Arquivo : Linha | Mensagem |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for item in results:
        extra = item.get("extra", {})
        severity = extra.get("severity", "INFO")
        rule = item.get("check_id", "-").split(".")[-1]
        file_path = item.get("path", "-").replace("/src/", "")
        line = item.get("start", {}).get("line", "-")
        msg = (extra.get("message") or "-").replace("\n", " ").replace("|", "/")
        if len(msg) > 110:
            msg = msg[:107] + "..."
        lines.append(f"| **{severity}** | `{rule}` | `{file_path}:{line}` | {msg} |")

    lines.append(
        "\n> **Ação recomendada:** Revise cada linha apontada no código-fonte. "
        "Foque primeiro em itens de severidade **ERROR** e **WARNING**.\n"
    )
    return "ALERTA", "\n".join(lines), len(results)


def main():
    parser = argparse.ArgumentParser(
        description="Gera relatório legível em Markdown a partir dos JSONs dos scanners."
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Caminho da pasta do projeto auditado.",
    )
    args = parser.parse_args()

    target_path = Path(args.target).expanduser().resolve()
    audit_dir = target_path / ".security-audit"

    if not audit_dir.exists():
        print(f"[ERRO] Pasta de auditoria não encontrada em: {audit_dir}")
        return

    gl_status, gl_md, gl_count = build_gitleaks_section(audit_dir)
    osv_status, osv_md, osv_count = build_osv_section(audit_dir)
    sg_status, sg_md, sg_count = build_semgrep_section(audit_dir)

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    report_content = f"""# Relatório de Auditoria de Segurança — `{target_path.name}`

**Gerado em:** {now}  
**Origem:** `sec-audit-kit` (Camada Determinística / Scanners Locais)

---

## Resumo Executivo

| Scanner | Status | Quantidade de Achados |
| :--- | :--- | :---: |
| **Gitleaks** (Segredos e Credenciais) | **{gl_status}** | {gl_count} |
| **OSV-Scanner** (Dependências / CVEs) | **{osv_status}** | {osv_count} |
| **Semgrep** (Análise de Código / SAST) | **{sg_status}** | {sg_count} |

---

## 1. Segredos no Código e Histórico Git (Gitleaks)

{gl_md}

---

## 2. Vulnerabilidades em Dependências (OSV-Scanner)

{osv_md}

---

## 3. Análise Estática de Código (Semgrep)

{sg_md}

---

## Notas Metodológicas
* Este relatório cobre exclusivamente a **varredura determinística automatizada**.
* Ausência de alertas não comprova ausência de falhas de autorização, lógica de negócio ou configuração de infraestrutura.
* Itens listados devem passar por triagem manual para separar falsos positivos de riscos reais alcançáveis.
"""

    report_path = audit_dir / "audit-report.md"
    report_path.write_text(report_content, encoding="utf-8")

    print("=" * 60)
    print(f"[OK] Relatório consolidado em: {report_path}")
    print(f"Resumo: Gitleaks ({gl_count}) | OSV ({osv_count}) | Semgrep ({sg_count})")
    print("=" * 60)


if __name__ == "__main__":
    main()