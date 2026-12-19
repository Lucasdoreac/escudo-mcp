"""Orquestração e interface de linha de comando do escudo-mcp."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Iterable

from .mcp_auditor import auditar_manifesto_mcp
from .modelos import Achado, RelatorioAuditoria, Severidade
from .publicacao import verificar_publicacao
from .relatorio import serializar_relatorio
from .segredos import verificar_segredos

DIRETORIOS_IGNORADOS = {".git", "node_modules", ".venv", "__pycache__", ".pytest_cache"}
TAMANHO_MAXIMO = 5_000_000


def auditar_caminho(alvo: Path, repos_privados: Iterable[str] = (), contatos_publicos: Iterable[str] = ()) -> RelatorioAuditoria:
    """Executa todas as verificações no arquivo ou árvore informada."""
    raiz = alvo.resolve()
    arquivos = [raiz] if raiz.is_file() else sorted(raiz.rglob("*"))
    verificados = 0
    achados: list[Achado] = []
    nao_lidos: list[str] = []
    base = raiz.parent if raiz.is_file() else raiz

    for arq in arquivos:
        if arq.is_symlink() or not arq.is_file():
            continue
        if any(parte in DIRETORIOS_IGNORADOS for parte in arq.relative_to(base).parts):
            continue
        try:
            if arq.stat().st_size > TAMANHO_MAXIMO:
                nao_lidos.append(str(arq.relative_to(base)))
                continue
            bruto = arq.read_bytes()
        except OSError:
            nao_lidos.append(str(arq.relative_to(base)))
            continue
        if b"\0" in bruto[:8192]:
            continue
        conteudo = bruto.decode("utf-8", errors="replace")

        verificados += 1
        achados.extend(verificar_segredos(arq, conteudo, base))
        achados.extend(auditar_manifesto_mcp(arq, conteudo, base))
        achados.extend(verificar_publicacao(arq, conteudo, base, repos_privados=repos_privados, contatos_publicos=contatos_publicos))

    return RelatorioAuditoria(alvo=str(raiz), arquivos_verificados=verificados, achados=achados, nao_lidos=nao_lidos)


def _carregar_politica(caminho: Path | None) -> dict[str, object]:
    if not caminho:
        return {}
    return json.loads(caminho.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="escudo-mcp", description="Auditor de segurança para MCP, segredos e publicação.")
    sub = parser.add_subparsers(dest="comando", required=True)

    aud = sub.add_parser("auditar", help="Audita um arquivo ou diretório.")
    aud.add_argument("alvo", type=Path, help="Diretório ou arquivo a inspecionar.")
    aud.add_argument("--formato", choices=("texto", "markdown", "json", "sarif"), default="texto")
    aud.add_argument("--politica", type=Path, help="Arquivo JSON com repos_privados, contatos_publicos e falhar_em.")
    aud.add_argument("--falhar-em", choices=[s.value for s in Severidade], default=None)
    aud.add_argument("--saida", type=Path, help="Arquivo onde gravar o relatório.")

    args = parser.parse_args(argv)
    if not args.alvo.exists():
        print(f"Alvo não encontrado: {args.alvo}", file=sys.stderr)
        return 1
    caminho_politica = args.politica
    if caminho_politica is None:
        raiz = args.alvo if args.alvo.is_dir() else args.alvo.parent
        candidata = raiz / "escudo-politica.json"
        if candidata.is_file():
            caminho_politica = candidata
            print(f"Política: {candidata}", file=sys.stderr)
    politica = _carregar_politica(caminho_politica)
    privados = politica.get("repos_privados", [])
    corte_txt = args.falhar_em or str(politica.get("falhar_em", "alta"))
    corte = Severidade(corte_txt)

    contatos = politica.get("contatos_publicos", [])
    relatorio = auditar_caminho(
        args.alvo,
        repos_privados=privados if isinstance(privados, list) else [],
        contatos_publicos=contatos if isinstance(contatos, list) else [],
    )
    texto = serializar_relatorio(relatorio, args.formato)

    if args.saida:
        args.saida.write_text(texto, encoding="utf-8")
    else:
        print(texto)

    return 2 if relatorio.deve_falhar(corte) else 0


if __name__ == "__main__":
    sys.exit(main())
