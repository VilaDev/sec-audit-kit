import argparse
import json
import subprocess
from datetime import datetime
from pathlib import Path

# Versões fixas das imagens (nunca usar :latest)
GITLEAKS_IMAGE = "zricethezav/gitleaks:v8.21.2"
OSV_SCANNER_IMAGE = "ghcr.io/google/osv-scanner:v1.9.1"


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

    # Gitleaks: 0 = limpo | 1 = segredos encontrados | outros = erro
    if result.returncode == 0:
        print("  [OK] Nenhum segredo encontrado.")
    elif result.returncode == 1:
        with open(report_file, "r", encoding="utf-8") as f:
            findings = json.load(f)
        print(f"  [ALERTA] {len(findings)} possível(is) segredo(s) encontrado(s)!")
        print(f"  Detalhes mascarados salvos em: {report_file}")
    else:
        print("  [ERRO] Falha ao executar o Gitleaks:")
        print(result.stderr.strip())


def run_osv_scanner(target_path: Path, audit_dir: Path) -> None:
    print("\n[Scanner] Executando OSV-Scanner (vulnerabilidades em dependências)...")
    report_file = audit_dir / "osv-scanner.json"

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

    # OSV-Scanner: 0 = limpo | 1 = vulnerabilidades encontradas | 128 = sem lockfiles
    if result.returncode == 0:
        print("  [OK] Nenhuma vulnerabilidade conhecida nas dependências.")
    elif result.returncode == 1:
        print("  [ALERTA] Vulnerabilidades encontradas nas dependências!")
        print(f"  Detalhes salvos em: {report_file}")
    elif result.returncode == 128:
        print("  [INFO] Nenhum arquivo de dependências (lockfile) encontrado neste projeto.")
    else:
        print("  [ERRO] Falha ao executar o OSV-Scanner:")
        print(result.stderr.strip())


def main():
    parser = argparse.ArgumentParser(
        description="Orquestrador local de auditoria de segurança (sec-audit-kit)."
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Caminho da pasta do projeto que será auditado.",
    )
    parser.add_argument(
        "--profile",
        required=True,
        choices=["L1-basico", "L2-multiuser", "L3-critico"],
        help="Nível de rigor da auditoria.",
    )

    args = parser.parse_args()
    target_path = Path(args.target).expanduser().resolve()

    if not target_path.exists() or not target_path.is_dir():
        print(f"[ERRO] A pasta alvo não existe: {target_path}")
        return

    profile = load_profile(args.profile)

    # Cria a pasta de saída dentro do projeto-alvo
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

    # Execução dos scanners definidos no perfil
    if "gitleaks" in profile["scanners"]:
        run_gitleaks(target_path, audit_dir)

    if "osv-scanner" in profile["scanners"]:
        run_osv_scanner(target_path, audit_dir)


if __name__ == "__main__":
    main()