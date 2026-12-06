import argparse
import json
from datetime import datetime
from pathlib import Path


def load_profile(profile_name: str) -> dict:
    kit_root = Path(__file__).parent
    profile_path = kit_root / "profiles" / f"{profile_name}.json"

    if not profile_path.exists():
        raise FileNotFoundError(f"Perfil não encontrado: {profile_path}")

    with open(profile_path, "r", encoding="utf-8") as f:
        return json.load(f)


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

    print("=" * 50)
    print(f"SEC-AUDIT-KIT | Início: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Projeto-alvo : {target_path.name} ({target_path})")
    print(f"Perfil       : {profile['name']} - {profile['description']}")
    print(f"Scanners     : {', '.join(profile['scanners'])}")
    print(f"Usar IA?     : {'Sim' if profile['use_ai'] else 'Não (apenas scanners locais)'}")
    print(f"Saída em     : {audit_dir}")
    print("=" * 50)


if __name__ == "__main__":
    main()