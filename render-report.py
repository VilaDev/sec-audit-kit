import argparse
import html
import json
import subprocess
from datetime import datetime
from pathlib import Path


def read_json_safe(file_path: Path):
    if not file_path.exists():
        return None
    content = file_path.read_text(encoding="utf-8").strip()
    if not content:
        return []
    try:
        return json.loads(content)
    except json.JSONDecodeError as err:
        print(f"  [AVISO] JSON inválido em {file_path.name}: {err}")
        return None


def extract_fixed_versions(vuln: dict) -> str:
    fixed = set()
    for affected in vuln.get("affected") or []:
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                if "fixed" in event:
                    fixed.add(event["fixed"])
    return ", ".join(sorted(fixed)) if fixed else "Verificar advisory"


def badge_html(text: str) -> str:
    upper = text.upper()
    cls = "badge-neutral"
    if upper in ("CRITICA", "CRÍTICA", "ERROR", "ALERTA"):
        cls = "badge-danger"
    elif upper in ("ALTA", "WARNING", "PROVAVEL", "PROVÁVEL"):
        cls = "badge-warn"
    elif upper in ("MEDIA", "MÉDIA", "HIPOTESE", "HIPÓTESE"):
        cls = "badge-info"
    elif upper in ("LIMPO", "BAIXA", "CONTROLE_VALIDADO", "VALIDADO"):
        cls = "badge-ok"
    return f'<span class="badge {cls}">{html.escape(text)}</span>'


def collect_gitleaks(audit_dir: Path) -> dict:
    data = read_json_safe(audit_dir / "gitleaks.json")
    if data is None:
        return {"status": "Não executado", "count": 0, "items": []}
    if not data:
        return {"status": "Limpo", "count": 0, "items": []}
    items = []
    for item in data:
        items.append({
            "rule": item.get("RuleID", "-"),
            "location": f"{item.get('File', '-')}:{item.get('StartLine', '-')}",
            "commit": (item.get("Commit") or "working tree")[:8],
            "desc": item.get("Description", "-"),
        })
    return {"status": "ALERTA", "count": len(items), "items": items}


def collect_osv(audit_dir: Path) -> dict:
    data = read_json_safe(audit_dir / "osv-scanner.json")
    if data is None:
        return {"status": "Não executado", "count": 0, "items": []}
    results = data.get("results") or []
    items = []
    for res in results:
        source = res.get("source", {}).get("path", "-").replace("/target/", "")
        for pkg_entry in res.get("packages") or []:
            pkg = pkg_entry.get("package", {})
            for vuln in pkg_entry.get("vulnerabilities") or []:
                vid = vuln.get("id", "-")
                aliases = vuln.get("aliases") or []
                cve = next((a for a in aliases if a.startswith("CVE-")), None)
                items.append({
                    "source": source,
                    "pkg": pkg.get("name", "-"),
                    "version": pkg.get("version", "-"),
                    "id": f"{vid} ({cve})" if cve and cve != vid else vid,
                    "fixed": extract_fixed_versions(vuln),
                    "summary": (vuln.get("summary") or "Sem resumo")[:100],
                })
    status = "ALERTA" if items else "Limpo"
    return {"status": status, "count": len(items), "items": items}


def collect_semgrep(audit_dir: Path) -> dict:
    data = read_json_safe(audit_dir / "semgrep.json")
    if data is None:
        return {"status": "Não executado", "count": 0, "items": []}
    results = data.get("results") or []
    items = []
    for item in results:
        extra = item.get("extra", {})
        items.append({
            "severity": extra.get("severity", "INFO"),
            "rule": item.get("check_id", "-").split(".")[-1],
            "location": f"{item.get('path', '-').replace('/src/', '')}:{item.get('start', {}).get('line', '-')}",
            "message": (extra.get("message") or "-").replace("\n", " ")[:130],
        })
    status = "ALERTA" if items else "Limpo"
    return {"status": status, "count": len(items), "items": items}


def collect_ai_findings(audit_dir: Path) -> dict:
    data = read_json_safe(audit_dir / "findings.json")
    if data is None:
        return {"status": "Não executado", "count": 0, "validated_count": 0, "items": []}

    items = data.get("findings") or []
    open_items = [f for f in items if str(f.get("status", "")).upper() != "CONTROLE_VALIDADO"]
    validated_items = [f for f in items if str(f.get("status", "")).upper() == "CONTROLE_VALIDADO"]

    if open_items:
        status = "ALERTA"
    elif validated_items:
        status = "Validado"
    else:
        status = "Limpo"

    return {
        "status": status,
        "count": len(open_items),
        "validated_count": len(validated_items),
        "items": items,
    }


def render_markdown(project: str, now: str, gl: dict, osv: dict, sg: dict, ai: dict) -> str:
    ai_summary = f"{ai['count']} aberto(s) / {ai['validated_count']} validado(s)" if ai["items"] else "0"
    md = [
        f"# Relatório de Auditoria de Segurança — `{project}`",
        f"**Gerado em:** {now}  \n**Origem:** `sec-audit-kit`\n",
        "---",
        "## Resumo Executivo\n",
        "| Camada / Scanner | Status | Achados |",
        "| :--- | :--- | :---: |",
        f"| **Gitleaks** (Segredos) | **{gl['status']}** | {gl['count']} |",
        f"| **OSV-Scanner** (Dependências) | **{osv['status']}** | {osv['count']} |",
        f"| **Semgrep** (SAST / Código) | **{sg['status']}** | {sg['count']} |",
        f"| **Análise Semântica (IA)** | **{ai['status']}** | {ai_summary} |\n",
    ]

    md.append("---\n## 1. Segredos (Gitleaks)\n")
    if gl["items"]:
        md.append("| Regra | Arquivo : Linha | Commit | Descrição |")
        md.append("| :--- | :--- | :--- | :--- |")
        for i in gl["items"]:
            md.append(f"| `{i['rule']}` | `{i['location']}` | `{i['commit']}` | {i['desc'].replace('|', '/')} |")
    else:
        md.append(f"_Status: {gl['status']}._")

    md.append("\n---\n## 2. Dependências (OSV-Scanner)\n")
    if osv["items"]:
        md.append("| Arquivo | Pacote | Versão | ID | Correção | Resumo |")
        md.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for i in osv["items"]:
            md.append(f"| `{i['source']}` | `{i['pkg']}` | `{i['version']}` | `{i['id']}` | `{i['fixed']}` | {i['summary'].replace('|', '/')} |")
    else:
        md.append(f"_Status: {osv['status']}._")

    md.append("\n---\n## 3. Análise Estática de Código (Semgrep)\n")
    if sg["items"]:
        md.append("| Severidade | Regra | Arquivo : Linha | Mensagem |")
        md.append("| :--- | :--- | :--- | :--- |")
        for i in sg["items"]:
            md.append(f"| **{i['severity']}** | `{i['rule']}` | `{i['location']}` | {i['message'].replace('|', '/')} |")
    else:
        md.append(f"_Status: {sg['status']}._")

    md.append("\n---\n## 4. Análise Semântica com IA (`findings.json`)\n")
    if ai["items"]:
        for f in ai["items"]:
            md.append(f"### `{f.get('id', '-')}` — {f.get('title', 'Sem título')}")
            md.append(
                f"- **Status:** `{f.get('status', '-')}` | "
                f"**Severidade:** `{f.get('severity', '-')}` | "
                f"**Confiança:** `{f.get('confidence', '-')}`"
            )
            md.append(f"- **Onde está:** `{f.get('location', '-')}`")
            md.append(f"- **Entenda a brecha:** {f.get('didactic_explanation', '-')}")
            md.append(f"- **Cadeia causal:** {f.get('causal_chain', '-')}")
            md.append(f"- **Como corrigir:** {f.get('remediation', '-')}")
            md.append(f"- **Teste de regressão:** {f.get('regression_test', '-')}\n")
    else:
        md.append(f"_Status: {ai['status']}. Para incluir, salve a resposta JSON da IA em `.security-audit/findings.json` e rode `sec-audit --render-only`._")

    return "\n".join(md) + "\n"


def render_html(project: str, now: str, gl: dict, osv: dict, sg: dict, ai: dict) -> str:
    def tr_list(rows: list[list[str]]) -> str:
        return "\n".join(
            "<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>"
            for row in rows
        )

    gl_html = (
        "<table><thead><tr><th>Regra</th><th>Arquivo : Linha</th><th>Commit</th><th>Descrição</th></tr></thead><tbody>"
        + tr_list([
            [f"<code>{html.escape(i['rule'])}</code>", f"<code>{html.escape(i['location'])}</code>",
             f"<code>{html.escape(i['commit'])}</code>", html.escape(i["desc"])]
            for i in gl["items"]
        ])
        + "</tbody></table>"
        if gl["items"] else f"<p class='muted'>Status: {html.escape(gl['status'])}.</p>"
    )

    osv_html = (
        "<table><thead><tr><th>Pacote</th><th>Versão</th><th>ID</th><th>Correção</th><th>Resumo</th></tr></thead><tbody>"
        + tr_list([
            [f"<code>{html.escape(i['pkg'])}</code>", f"<code>{html.escape(i['version'])}</code>",
             f"<code>{html.escape(i['id'])}</code>", f"<code>{html.escape(i['fixed'])}</code>",
             html.escape(i["summary"])]
            for i in osv["items"]
        ])
        + "</tbody></table>"
        if osv["items"] else f"<p class='muted'>Status: {html.escape(osv['status'])}.</p>"
    )

    sg_html = (
        "<table><thead><tr><th>Severidade</th><th>Regra</th><th>Arquivo : Linha</th><th>Mensagem</th></tr></thead><tbody>"
        + tr_list([
            [badge_html(i["severity"]), f"<code>{html.escape(i['rule'])}</code>",
             f"<code>{html.escape(i['location'])}</code>", html.escape(i["message"])]
            for i in sg["items"]
        ])
        + "</tbody></table>"
        if sg["items"] else f"<p class='muted'>Status: {html.escape(sg['status'])}.</p>"
    )

    ai_cards = []
    for f in ai["items"]:
        ai_cards.append(f"""
        <div class="finding-card">
          <div class="finding-header">
            <h3><code>{html.escape(str(f.get('id', '-')))}</code> — {html.escape(str(f.get('title', 'Sem título')))}</h3>
            <div class="badges">
              {badge_html(str(f.get('severity', '-')))}
              {badge_html(str(f.get('status', '-')))}
              <span class="badge badge-neutral">Confiança: {html.escape(str(f.get('confidence', '-')))}</span>
            </div>
          </div>
          <p><strong>Onde está:</strong> <code>{html.escape(str(f.get('location', '-')))}</code></p>
          <p><strong>Entenda a brecha:</strong> {html.escape(str(f.get('didactic_explanation', '-')))}</p>
          <p><strong>Cadeia causal:</strong> {html.escape(str(f.get('causal_chain', '-')))}</p>
          <p><strong>Como corrigir:</strong> {html.escape(str(f.get('remediation', '-')))}</p>
          <p><strong>Teste de regressão:</strong> {html.escape(str(f.get('regression_test', '-')))}</p>
        </div>""")

    ai_html = "\n".join(ai_cards) if ai_cards else (
        f"<p class='muted'>Status: {html.escape(ai['status'])}. "
        "Para incluir a análise semântica, salve a saída da IA em <code>.security-audit/findings.json</code> "
        "e rode <code>sec-audit --render-only</code>.</p>"
    )

    ai_sub = f"<div class='card-sub'>{ai['validated_count']} controle(s) validado(s)</div>" if ai["validated_count"] else ""

    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Auditoria de Segurança — {html.escape(project)}</title>
<style>
  :root {{
    --bg: #0d1117; --surface: #161b22; --border: #30363d;
    --text: #e6edf3; --muted: #8b949e; --accent: #58a6ff;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg); color: var(--text); margin: 0; padding: 32px 24px; line-height: 1.55;
  }}
  .container {{ max-width: 1120px; margin: 0 auto; }}
  header {{ border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 24px; }}
  h1 {{ margin: 0 0 6px 0; font-size: 1.7rem; }}
  h2 {{ margin-top: 32px; border-bottom: 1px solid var(--border); padding-bottom: 8px; font-size: 1.25rem; color: var(--accent); }}
  .meta {{ color: var(--muted); font-size: 0.9rem; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 16px; margin: 20px 0; }}
  .card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 16px; }}
  .card-title {{ font-size: 0.85rem; color: var(--muted); margin-bottom: 8px; }}
  .card-num {{ font-size: 1.8rem; font-weight: 700; margin-right: 10px; }}
  .card-sub {{ font-size: 0.8rem; color: #8ff0b3; margin-top: 6px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 0.88rem; background: var(--surface); border-radius: 8px; overflow: hidden; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ background: #1f2630; font-weight: 600; color: #c9d1d9; }}
  code {{ background: rgba(110,118,129,0.22); padding: 2px 5px; border-radius: 4px; font-family: ui-monospace, monospace; font-size: 0.85em; word-break: break-word; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 0.75rem; font-weight: 600; }}
  .badge-danger {{ background: #6e1a21; color: #ffb4b4; }}
  .badge-warn {{ background: #63420a; color: #ffd68a; }}
  .badge-info {{ background: #133b66; color: #9ecbff; }}
  .badge-ok {{ background: #134729; color: #8ff0b3; }}
  .badge-neutral {{ background: #2b313a; color: #c9d1d9; }}
  .finding-card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 18px; margin: 14px 0; page-break-inside: avoid; }}
  .finding-header {{ display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; border-bottom: 1px solid var(--border); padding-bottom: 10px; margin-bottom: 12px; }}
  .finding-header h3 {{ margin: 0; font-size: 1.05rem; }}
  .muted {{ color: var(--muted); }}
  .print-btn {{ float: right; background: #238636; color: #fff; border: none; padding: 8px 14px; border-radius: 6px; cursor: pointer; font-weight: 600; }}
  .print-btn:hover {{ background: #2ea043; }}
  @media print {{
    body {{ background: #fff; color: #111; padding: 0; }}
    .card, table, .finding-card {{ background: #fff; border-color: #ccc; }}
    th {{ background: #f0f0f0; color: #111; }}
    code {{ background: #f3f4f6; color: #111; }}
    h2 {{ color: #111; }}
    .print-btn {{ display: none; }}
    .badge {{ border: 1px solid #999; color: #111; background: #eee; }}
    .card-sub {{ color: #134729; }}
  }}
</style>
</head>
<body>
<div class="container">
  <header>
    <button class="print-btn" onclick="window.print()">Salvar / Imprimir PDF</button>
    <h1>Auditoria de Segurança — <code>{html.escape(project)}</code></h1>
    <div class="meta">Gerado em {html.escape(now)} &middot; Origem: sec-audit-kit</div>
  </header>

  <div class="grid">
    <div class="card"><div class="card-title">Gitleaks (Segredos)</div><span class="card-num">{gl['count']}</span>{badge_html(gl['status'])}</div>
    <div class="card"><div class="card-title">OSV-Scanner (Dependências)</div><span class="card-num">{osv['count']}</span>{badge_html(osv['status'])}</div>
    <div class="card"><div class="card-title">Semgrep (Código / SAST)</div><span class="card-num">{sg['count']}</span>{badge_html(sg['status'])}</div>
    <div class="card"><div class="card-title">Análise Semântica (IA)</div><span class="card-num">{ai['count']}</span>{badge_html(ai['status'])}{ai_sub}</div>
  </div>

  <h2>1. Segredos no Código e Histórico Git (Gitleaks)</h2>
  {gl_html}

  <h2>2. Vulnerabilidades em Dependências (OSV-Scanner)</h2>
  {osv_html}

  <h2>3. Análise Estática de Código (Semgrep)</h2>
  {sg_html}

  <h2>4. Análise Semântica com IA (findings.json)</h2>
  {ai_html}
</div>
</body>
</html>
"""


def open_in_windows_browser(html_path: Path) -> None:
    try:
        win_path = subprocess.check_output(["wslpath", "-w", str(html_path)], text=True).strip()
        subprocess.run(["explorer.exe", win_path])
    except Exception:
        print(f"  [INFO] Abra manualmente no navegador: {html_path}")


def main():
    parser = argparse.ArgumentParser(
        description="Gera relatórios em Markdown e HTML (pronto para PDF) a partir dos achados."
    )
    parser.add_argument("--target", default=".", help="Pasta do projeto auditado (padrão: pasta atual).")
    parser.add_argument("--open", action="store_true", help="Abre o relatório HTML no navegador do Windows.")
    args = parser.parse_args()

    target_path = Path(args.target).expanduser().resolve()
    audit_dir = target_path / ".security-audit"

    if not audit_dir.exists():
        print(f"[ERRO] Pasta .security-audit não encontrada em: {target_path}")
        return

    gl = collect_gitleaks(audit_dir)
    osv = collect_osv(audit_dir)
    sg = collect_semgrep(audit_dir)
    ai = collect_ai_findings(audit_dir)

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    md_path = audit_dir / "audit-report.md"
    html_path = audit_dir / "audit-report.html"

    md_path.write_text(render_markdown(target_path.name, now, gl, osv, sg, ai), encoding="utf-8")
    html_path.write_text(render_html(target_path.name, now, gl, osv, sg, ai), encoding="utf-8")

    print("=" * 60)
    print(f"[OK] Markdown : {md_path}")
    print(f"[OK] HTML/PDF : {html_path}")
    print(
        f"Resumo        : Gitleaks({gl['count']}) | OSV({osv['count']}) | "
        f"Semgrep({sg['count']}) | IA({ai['count']} abertos, {ai['validated_count']} validados)"
    )
    print("=" * 60)

    if args.open:
        open_in_windows_browser(html_path)


if __name__ == "__main__":
    main()