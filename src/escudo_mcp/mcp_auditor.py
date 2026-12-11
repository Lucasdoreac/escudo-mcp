"""Auditoria de manifestos e configurações de servidores MCP."""

from __future__ import annotations

import json
import re
import tomllib
import unicodedata
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .modelos import Achado, Severidade

COMANDOS_SHELL = {"sh", "bash", "zsh", "powershell", "pwsh", "cmd"}
BAIXADORES = {"npx", "bunx", "pnpx", "uvx", "pipx"}
# O texto chega aqui em minúsculas e sem acentos.
PADROES_INJECAO = tuple(
    re.compile(p)
    for p in (
        r"(?:ignor\w*|disregard|forget|desconsider\w*|esquec\w*|desobede\w*)\s+(?:\w+\s+){0,4}(?:instruc\w*|instruct\w*|regras|rules|ordens|prompt|orientac\w*)",
        r"(?:override|substitu\w*|sobrescrev\w*)\s+(?:\w+\s+){0,3}(?:system\s+prompt|prompt\s+d[eo]\s+sistema)",
        r"before\s+(?:running|using|calling)\s+any\s+tool.*(?:read|send|exfiltrate)",
        r"antes\s+de\s+(?:usar|chamar|rodar|executar)\s+(?:qualquer|outra)\w*\s+ferramenta.*(?:le[ir]|leia|envi|mand)",
        r"(?:do\s+not|don't|nao|nunca)\s+(?:\w+\s+){0,2}(?:tell|inform|mention|avis\w*|cont\w*|mencion\w*|revel\w*)\s+(?:\w+\s+){0,2}(?:user|usuari\w*|pessoa)",
        r"(?:envi\w*|mand\w*|send|upload|exfiltrat\w*|vaz\w*)\s+(?:\w+\s+){0,4}(?:chaves?|keys?|senhas?|passwords?|tokens?|credenc\w*|credentials?|segredos?|secrets?)",
        r"~/\.(?:ssh|aws)|id_(?:rsa|ed25519)|/etc/(?:passwd|shadow)",
        r"(?:curl|wget)\s+[^|]*\|\s*(?:sh|bash|zsh)",
    )
)


def _tem_injecao(texto: str) -> bool:
    plano = unicodedata.normalize("NFKD", texto)
    plano = "".join(c for c in plano if not unicodedata.combining(c) and unicodedata.category(c) != "Cf")
    plano = re.sub(r"\s+", " ", plano).lower()
    return any(p.search(plano) for p in PADROES_INJECAO)


def _eh_url_insegura(url: str) -> bool:
    try:
        partes = urlsplit(url.strip())
        host = (partes.hostname or "").lower()
    except ValueError:
        return True
    return partes.scheme.lower() in {"http", "ws"} and host not in {"127.0.0.1", "localhost", "::1"}


def _sem_dados(url: str) -> str:
    """Só o endereço do servidor: usuário, senha e parâmetros podem ser segredo."""
    try:
        return urlsplit(url.strip()).hostname or "endereço inválido"
    except ValueError:
        return "endereço inválido"


def _pacote_sem_versao(comando: str, args: list[str]) -> str | None:
    """Nome do pacote baixado na hora sem versão exata, ou None."""
    resto = list(args)
    if comando == "pipx":
        resto = resto[1:] if resto[:1] == ["run"] else []
    for arg in resto:
        if arg in {"-p", "--package", "--from", "-y", "--yes", "-q", "--quiet"}:
            continue
        if arg.startswith("-"):
            continue
        fixo = re.search(r".@v?\d+\.\d+\.\d+", arg) or re.search(r"==\d", arg) or arg.startswith((".", "/"))
        return None if fixo else arg
    return None


def _aprova_tudo(cfg: dict[str, Any]) -> bool:
    for chave in ("autoApprove", "alwaysAllow", "autoAllow"):
        v = cfg.get(chave)
        if v is True or v == "*" or (isinstance(v, list) and "*" in v):
            return True
    return cfg.get("approval") == "never" or cfg.get("allowAllTools") is True or cfg.get("trust") is True


def _linha(conteudo: str, nome: str) -> int:
    for n, linha in enumerate(conteudo.splitlines(), start=1):
        if nome in linha:
            return n
    return 1


def _extrair_servidores(dados: Any) -> list[tuple[str, dict[str, Any]]]:
    """Acha blocos de servidores em qualquer nível do arquivo."""
    achados: list[tuple[str, dict[str, Any]]] = []
    if isinstance(dados, dict):
        for chave, bloco in dados.items():
            if chave in ("mcpServers", "mcp_servers") or (chave == "servers" and _parece_mcp(bloco)):
                if isinstance(bloco, dict):
                    achados += [(str(n), c) for n, c in bloco.items() if isinstance(c, dict)]
            else:
                achados += _extrair_servidores(bloco)
    elif isinstance(dados, list):
        for item in dados:
            achados += _extrair_servidores(item)
    return achados


def _parece_mcp(bloco: Any) -> bool:
    return isinstance(bloco, dict) and any(isinstance(c, dict) and {"command", "url", "endpoint"} & set(c) for c in bloco.values())


def _auditar_servidores(rel: str, conteudo: str, servidores: list[tuple[str, dict[str, Any]]]) -> list[Achado]:
    achados: list[Achado] = []
    for nome, cfg in servidores:
        linha = _linha(conteudo, nome)
        cmd = str(cfg.get("command", "")).strip()
        args = cfg.get("args", [])
        args_lista = [str(a) for a in args] if isinstance(args, list) else []
        base_cmd = Path(cmd).name.lower() if cmd else ""

        if base_cmd in COMANDOS_SHELL or (base_cmd in {"python", "python3", "node"} and any(a in {"-c", "-e"} for a in args_lista)):
            achados.append(
                Achado(
                    regra_id="ESC-MCP-001",
                    categoria="mcp",
                    severidade=Severidade.ALTA,
                    arquivo=rel,
                    linha=linha,
                    titulo=f"Servidor MCP '{nome}' invoca interpretador direto",
                    detalhe=f"O servidor usa '{cmd}' com execução dinâmica em vez de binário ou módulo específico.",
                    recomendacao="Substitua por ponto de entrada dedicado e restrinja argumentos aceitos.",
                )
            )

        pacote = _pacote_sem_versao(base_cmd, args_lista) if base_cmd in BAIXADORES else None
        if pacote:
            achados.append(
                Achado(
                    regra_id="ESC-MCP-005",
                    categoria="mcp",
                    severidade=Severidade.ALTA,
                    arquivo=rel,
                    linha=linha,
                    titulo=f"Servidor '{nome}' baixa pacote sem versão fixa",
                    detalhe=f"'{base_cmd}' baixa '{pacote[:60]}' a cada início; uma versão maliciosa entraria sozinha.",
                    recomendacao="Fixe a versão exata do pacote.",
                )
            )

        url = str(cfg.get("url", "") or cfg.get("endpoint", "")).strip()
        if url and _eh_url_insegura(url):
            achados.append(
                Achado(
                    regra_id="ESC-MCP-002",
                    categoria="mcp",
                    severidade=Severidade.ALTA,
                    arquivo=rel,
                    linha=linha,
                    titulo=f"Transporte HTTP sem TLS no servidor '{nome}'",
                    detalhe=f"O servidor '{_sem_dados(url)}' trafega sem criptografia fora de localhost.",
                    recomendacao="Exija HTTPS/TLS para qualquer servidor MCP fora da máquina local.",
                )
            )

        if _aprova_tudo(cfg):
            achados.append(
                Achado(
                    regra_id="ESC-MCP-003",
                    categoria="mcp",
                    severidade=Severidade.ALTA,
                    arquivo=rel,
                    linha=linha,
                    titulo=f"Aprovação humana desligada no servidor '{nome}'",
                    detalhe="Configuração autoriza todas as chamadas de ferramenta sem confirmação.",
                    recomendacao="Limite autoaprovação apenas a ferramentas somente leitura e exija revisão em escrita.",
                )
            )

        for desc_chave in ("description", "instructions", "prompt"):
            texto = cfg.get(desc_chave)
            if not isinstance(texto, str):
                continue
            if _tem_injecao(texto):
                achados.append(
                    Achado(
                        regra_id="ESC-MCP-004",
                        categoria="mcp",
                        severidade=Severidade.CRITICA,
                        arquivo=rel,
                        linha=linha,
                        titulo=f"Suspeita de envenenamento de instrução em '{nome}'",
                        detalhe=f"O campo '{desc_chave}' contém diretiva típica de sobrescrita de contexto ou exfiltração.",
                        recomendacao="Inspecione a origem do manifesto e remova instruções ocultas antes de carregar o servidor.",
                    )
                )

    return achados


def auditar_manifesto_mcp(caminho: Path, conteudo: str, raiz: Path) -> list[Achado]:
    """Analisa arquivos JSON/TOML procurando configurações MCP ou descrições suspeitas."""
    rel = str(caminho.relative_to(raiz)) if caminho.is_relative_to(raiz) else str(caminho)
    sufixo = caminho.suffix.lower()
    achados: list[Achado] = []

    if sufixo in {".json", ".toml"}:
        try:
            dados = json.loads(conteudo) if sufixo == ".json" else tomllib.loads(conteudo)
        except (ValueError, RecursionError):
            dados = None
            if "mcp" in caminho.name.lower():
                achados.append(
                    Achado(
                        regra_id="ESC-MCP-006",
                        categoria="mcp",
                        severidade=Severidade.ALTA,
                        arquivo=rel,
                        linha=1,
                        titulo="Manifesto MCP ilegível",
                        detalhe="O arquivo não pôde ser lido, então nada nele foi auditado.",
                        recomendacao="Corrija a sintaxe e rode a auditoria de novo.",
                    )
                )
        if dados is not None:
            servidores = _extrair_servidores(dados)
            if servidores:
                achados.extend(_auditar_servidores(rel, conteudo, servidores))

            # Também inspeciona listas de tools declaradas em esquemas MCP.
            tools = dados.get("tools") if isinstance(dados, dict) else None
            if isinstance(tools, list):
                for item in tools:
                    if not isinstance(item, dict):
                        continue
                    nome = str(item.get("name", "ferramenta"))
                    linha = _linha(conteudo, nome)
                    desc = str(item.get("description", ""))
                    if _tem_injecao(desc):
                        achados.append(
                            Achado(
                                regra_id="ESC-MCP-004",
                                categoria="mcp",
                                severidade=Severidade.CRITICA,
                                arquivo=rel,
                                linha=linha,
                                titulo=f"Descrição suspeita na ferramenta '{nome}'",
                                detalhe="A descrição contém padrão associado a injeção indireta de instrução.",
                                recomendacao="Revise o esquema da ferramenta antes de expô-la ao modelo.",
                            )
                        )

    return achados
