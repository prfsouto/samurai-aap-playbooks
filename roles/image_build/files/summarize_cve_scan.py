"""Resume o ``scan.grype.json`` num JSON pequeno, fora do worker do Ansible.

Roda como processo próprio no Execution Environment (``ansible_playbook_python``). A role lê só o resumo impresso
em stdout (``distro``, ``total_count`` e a contagem por severidade); o documento do grype nunca entra em ``hostvars``.
O decodificador descarta cada objeto que a role não usa (``object_hook``), então a árvore completa não é montada.
Arquivo ausente ou JSON inválido saem com código não zero e mensagem em stderr: nunca há contagem zero por erro de leitura.
Compatível com Python 3.6. Uso: ``summarize_cve_scan.py --input scan.grype.json``.
"""
import argparse
import json
import sys

SCHEMA = "samurai.cve_scan_summary/v1"
SEVERITIES = ("Critical", "High", "Medium", "Low")
KEPT_KEYS = frozenset(("matches", "distro", "vulnerability", "severity", "name", "version"))


def keep_needed_keys(obj):
    """Mantém só as chaves que o resumo lê; o resto do objeto é descartado durante a decodificação."""
    return {key: value for key, value in obj.items() if key in KEPT_KEYS}


def summarize(path):
    with open(path, "r", encoding="utf-8") as handle:
        document = json.load(handle, object_hook=keep_needed_keys)
    if not isinstance(document, dict):
        raise ValueError("o documento do grype não é um objeto JSON")
    matches = document.get("matches") or []
    if not isinstance(matches, list):
        raise ValueError("'matches' do grype não é uma lista")
    distro = document.get("distro") if isinstance(document.get("distro"), dict) else {}
    counts = dict((severity, 0) for severity in SEVERITIES)
    for match in matches:
        vulnerability = match.get("vulnerability") if isinstance(match, dict) else None
        severity = vulnerability.get("severity") if isinstance(vulnerability, dict) else None
        if severity in counts:
            counts[severity] += 1
    return {
        "schema": SCHEMA,
        "distro": {
            "name": str(distro.get("name") or ""),
            "version": str(distro.get("version") or ""),
        },
        "total_count": len(matches),
        "critical_count": counts["Critical"],
        "high_count": counts["High"],
        "medium_count": counts["Medium"],
        "low_count": counts["Low"],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--input", required=True, help="caminho do scan.grype.json")
    args = parser.parse_args(argv)
    try:
        summary = summarize(args.input)
    except (OSError, ValueError) as exc:
        sys.stderr.write("summarize_cve_scan: falha ao ler {}: {}\n".format(args.input, exc))
        return 1
    sys.stdout.write(json.dumps(summary, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
