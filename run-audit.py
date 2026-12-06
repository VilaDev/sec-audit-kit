import argparse
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

# Versões fixas das imagens (nunca usar :latest)
GITLEAKS_IMAGE = "zricethezav/gitleaks:v8.21.2"
OSV_SCANNER_IMAGE = "ghcr.io/google/osv-scanner:v1.9.1"
SEMGREP_IMAGE = "semgrep/semgrep:1.99.0"


def load_profile(profile_name: str) -> dict:
    kit_root = Path(__file__).parent
    profile_path = kit_root / "profiles" / f"{profile_name}.json"

    if not profile_path.exists():
        raise FileNotFoundError(f"Perfil não encontrado: {profile_path}")

    with open(profile_path, "r", encoding="utf-8") as f:
        return json.load(f)


def run_gitleaks(target_path: Path, audit_dir: Path) -> None:
    print("\n[Scanner] Executando Gitleaks (segredos no código e histórico Git)...")
    report_file = audit_dir / "gitleaks.json"

    cmd = [
        "docker", "run", "--rm",
        "--network", "none",
        "-v", f"{target_path}:/target:ro",
        "-v", f"{audit_dir}:/out",
        GITLEAKS_IMAGE,
        "detect",
        "--source=/target",
        "--report-format=json",
        "--report-path=/out/gitleaks.json",
        "--redact",
    ]

    result = subprocess.run(cmd, capture_output=True, text=True)

    if result.returncode == 0:
        print("  [OK] Nenhum segredo encontrado.")
    elif result.returncode == 1:
        with open(report_file, "r", encoding="utf-8") as f:
            findings = json.load(f)
        print(f"  [ALERTA] {len(findings)} possível(is) segredo(s) encontrado(s)!")
    else:
        print("  [ERRO] Falha ao executar o Gitleaks:")
        print(result.stderr.strip())


def run_osv_scanner(target_path: Path, audit_dir: Path) -> None:
    print("\n[Scanner] Executando OSV-Scanner (vulnerabilidades em dependências)...")

    cmd = [
        "docker", "run", "--rm",
        "-v", f"{target_path}:/target:ro",
        "-v", f"{audit_dir}:/out",
        OSV_SCANNER_IMAGE,
        "scan",
        "--recursive",
        "--format=json",
        "--output=/out/osv-scanner.json",
        "/target",
    ]

    result = subprocess.run(cmd, capture_output=True, text=True)

    if result.returncode == 0:
        print("  [OK] Nenhuma vulnerabilidade conhecida nas dependências.")
    elif result.returncode == 1:
        print("  [ALERTA] Vulnerabilidades encontradas nas dependências!")
    elif result.returncode == 128:
        print("  [INFO] Nenhum arquivo de dependências (lockfile) encontrado.")
    else:
        print("  [ERRO] Falha ao executar o OSV-Scanner:")
        print(result.stderr.strip())


def run_semgrep(target_path: Path, audit_dir: Path) -> None:
    print("\n[Scanner] Executando Semgrep (análise estática de código / SAST)...")
    report_file = audit_dir / "semgrep.json"

    cmd = [
        "docker", "run", "--rm",
        "-v", f"{target_path}:/src:ro",
        "-v", f"{audit_dir}:/out",
        SEMGREP_IMAGE,
        "semgrep", "scan",
        "--config=p/default",
        "--json",
        "--output=/out/semgrep.json",
        "--metrics=off",
        "/src",
    ]

    result = subprocess.run(cmd, capture_output=True, text=True)

    if result.returncode == 0 and report_file.exists():
        with open(report_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        count = len(data.get("results", []))
        if count == 0:
            print("  [OK] Nenhum padrão inseguro detectado no código.")
        else:
            print(f"  [ALERTA] {count} padrão(ões) suspeito(s) encontrado(s) no código!")
    else:
        print("  [ERRO] Falha ao executar o Semgrep:")
        print(result.stderr.strip())


def generate_ai_prompt_pack(target_path: Path, audit_dir: Path, profile: dict) -> None:
    kit_root = Path(__file__).parent
    prompts_dir = kit_root / "prompts"
    schema_path = kit_root / "schemas" / "findings.schema.json"
    report_path = audit_dir / "audit-report.md"

    sections = [
        f"# PACOTE DE AUDITORIA SEMÂNTICA — `{target_path.name}`",
        f"**Perfil aplicado:** `{profile['name']}`  \n"
        f"**Gerado em:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n",
        "> **Instrução de uso:** Forneça este arquivo junto com os arquivos críticos do projeto "
        "(rotas, controllers, middlewares de auth, models e serviços) em qualquer ferramenta de IA.\n",
        "---",
    ]

    for mod_name in profile.get("ai_modules", []):
        mod_file = prompts_dir / mod_name
        if mod_file.exists():
            sections.append(mod_file.read_text(encoding="utf-8").strip())
            sections.append("---")

    if report_path.exists():
        sections.append("## CONTEXTO: RESULTADO PRÉVIO DOS SCANNERS LOCAIS")
        sections.append(
            "Os scanners determinísticos já rodaram localmente. Não repita estes achados "
            "a menos que eles se conectem a uma falha arquitetural mais grave (chaining):\n"
        )
        sections.append(report_path.read_text(encoding="utf-8").strip())
        sections.append("---")

    if schema_path.exists():
        sections.append("## FORMATO DE SAÍDA OBRIGATÓRIO (JSON)")
        sections.append(
            "Ao concluir a análise, retorne um bloco JSON válido seguindo estritamente "
            "o schema abaixo (salve-o depois como `.security-audit/findings.json`):\n"
        )
        sections.append(f"```json\n{schema_path.read_text(encoding='utf-8').strip()}\n```")

    pack_path = audit_dir / "ai-prompt-pack.md"
    pack_path.write_text("\n\n".join(sections), encoding="utf-8")
    print(f"\n[IA] Pacote de prompt sob demanda gerado em: {pack_path}")


def main():
    parser = argparse.ArgumentParser(
        description="Orquestrador local de auditoria de segurança (sec-audit-kit)."
    )
    parser.add_argument(
        "--target",
        default=".",
        help="Pasta do projeto a auditar (padrão: pasta atual).",
    )
    parser.add_argument(
        "--profile",
        choices=["L1-basico", "L2-multiuser", "L3-critico"],
        help="Nível de rigor da auditoria (obrigatório, exceto com --render-only).",
    )
    parser.add_argument(
        "--render-only",
        action="store_true",
        help="Apenas regenera os relatórios MD/HTML (útil após salvar findings.json da IA).",
    )
    parser.add_argument(
        "--open",
        action="store_true",
        help="Abre o relatório HTML automaticamente no navegador do Windows.",
    )

    args = parser.parse_args()
    target_path = Path(args.target).expanduser().resolve()

    if not target_path.exists() or not target_path.is_dir():
        print(f"[ERRO] A pasta alvo não existe: {target_path}")
        return

    render_script = Path(__file__).parent / "render-report.py"
    render_cmd = [sys.executable, str(render_script), "--target", str(target_path)]
    if args.open:
        render_cmd.append("--open")

    if args.render_only:
        subprocess.run(render_cmd)
        return

    if not args.profile:
        parser.error("Informe --profile (L1-basico, L2-multiuser ou L3-critico), ou use --render-only.")

    profile = load_profile(args.profile)
    audit_dir = target_path / ".security-audit"
    audit_dir.mkdir(exist_ok=True)

    print("=" * 60)
    print(f"SEC-AUDIT-KIT | Início: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Projeto-alvo : {target_path.name} ({target_path})")
    print(f"Perfil       : {profile['name']} - {profile['description']}")
    print(f"Scanners     : {', '.join(profile['scanners'])}")
    print(f"Usar IA?     : {'Sim' if profile['use_ai'] else 'Não (apenas scanners locais)'}")
    print(f"Saída em     : {audit_dir}")
    print("=" * 60)

    if "gitleaks" in profile["scanners"]:
        run_gitleaks(target_path, audit_dir)

    if "osv-scanner" in profile["scanners"]:
        run_osv_scanner(target_path, audit_dir)

    if "semgrep" in profile["scanners"]:
        run_semgrep(target_path, audit_dir)

    print("\n[Relatório] Consolidando resultados...")
    subprocess.run(render_cmd)

    if profile.get("use_ai"):
        generate_ai_prompt_pack(target_path, audit_dir, profile)


if __name__ == "__main__":
    main()