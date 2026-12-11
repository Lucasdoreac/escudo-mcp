"""Formatadores de relatório (Texto, Markdown, JSON e SARIF 2.1.0)."""

from __future__ import annotations

import json
from typing import Any

from .modelos import RelatorioAuditoria


def formatar_texto(relatorio: RelatorioAuditoria) -> str:
    """Resumo legível para terminal e inspeção rápida."""
    contagem = relatorio.contar_por_severidade()
    linhas = [
        f"Alvo: {relatorio.alvo}",
        f"Arquivos verificados: {relatorio.arquivos_verificados}",
        f"Achados: {len(relatorio.achados)} "
        f"(crítica={contagem['critica']}, alta={contagem['alta']}, média={contagem['media']}, baixa={contagem['baixa']})",
    ]
    if relatorio.nao_lidos:
        linhas.append(f"Não lidos: {', '.join(relatorio.nao_lidos)}")
    for a in relatorio.achados:
        trecho = f" [{a.trecho_mascarado}]" if a.trecho_mascarado else ""
        linhas.append(f"- [{a.severidade.value.upper()}] {a.regra_id} {a.arquivo}:{a.linha}: {a.titulo}{trecho}")
    return "\n".join(linhas)


def formatar_markdown(relatorio: RelatorioAuditoria) -> str:
    """Tabela Markdown pronta para comentários em Pull Request."""
    contagem = relatorio.contar_por_severidade()
    linhas = [
        "## Relatório `escudo-mcp`",
        "",
        f"- **Alvo:** `{relatorio.alvo}`",
        f"- **Arquivos verificados:** {relatorio.arquivos_verificados}",
        f"- **Resumo:** {contagem['critica']} crítica(s), {contagem['alta']} alta(s), {contagem['media']} média(s), {contagem['baixa']} baixa(s)",
        "",
    ]
    if not relatorio.achados:
        linhas.append("Nenhum achado encontrado.")
        return "\n".join(linhas)

    linhas.extend(
        [
            "| Severidade | Regra | Local | Descrição |",
            "|---|---|---|---|",
        ]
    )
    for a in relatorio.achados:
        trecho = f" (`{a.trecho_mascarado}`)" if a.trecho_mascarado else ""
        linhas.append(f"| {a.severidade.value} | `{a.regra_id}` | `{a.arquivo}:{a.linha}` | {a.titulo}{trecho} |")
    return "\n".join(linhas)


def formatar_sarif(relatorio: RelatorioAuditoria) -> dict[str, Any]:
    """Gera documento SARIF 2.1.0 compatível com GitHub Code Scanning."""
    regras_vistas: dict[str, dict[str, Any]] = {}
    resultados: list[dict[str, Any]] = []

    for a in relatorio.achados:
        if a.regra_id not in regras_vistas:
            regras_vistas[a.regra_id] = {
                "id": a.regra_id,
                "name": a.titulo,
                "shortDescription": {"text": a.titulo},
                "help": {"text": a.recomendacao},
                "defaultConfiguration": {"level": a.severidade.nivel_sarif},
            }
        resultados.append(
            {
                "ruleId": a.regra_id,
                "level": a.severidade.nivel_sarif,
                "message": {"text": f"{a.titulo}. {a.detalhe}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": a.arquivo},
                            "region": {"startLine": max(1, a.linha)},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "escudo-mcp",
                        "version": "0.2.0",
                        "rules": list(regras_vistas.values()),
                    }
                },
                "results": resultados,
            }
        ],
    }


def serializar_relatorio(relatorio: RelatorioAuditoria, formato: str) -> str:
    """Despacha o formato de saída escolhido."""
    if formato == "texto":
        return formatar_texto(relatorio)
    if formato == "markdown":
        return formatar_markdown(relatorio)
    if formato == "json":
        return json.dumps(relatorio.para_dict(), ensure_ascii=False, indent=2)
    if formato == "sarif":
        return json.dumps(formatar_sarif(relatorio), ensure_ascii=False, indent=2)
    raise ValueError(f"Formato desconhecido: {formato}")
