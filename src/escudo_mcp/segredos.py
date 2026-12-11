"""Auditor de segredos e credenciais com mascaramento obrigatório."""

from __future__ import annotations

import math
import re
from pathlib import Path

from .modelos import Achado, Severidade

PADROES_SEGREDOS: tuple[tuple[str, str, re.Pattern[str], Severidade], ...] = (
    ("ESC-SEC-001", "Chave privada PEM detectada", re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----"), Severidade.CRITICA),
    ("ESC-SEC-002", "Token do GitHub exposto", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"), Severidade.CRITICA),
    (
        "ESC-SEC-003",
        "Chave de provedor de IA, nuvem ou pagamento",
        re.compile(
            r"\b(?:sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}|(?:sk|rk)_live_[A-Za-z0-9]{16,}|A(?:KIA|SIA)[0-9A-Z]{16}"
            r"|AIza[A-Za-z0-9_-]{35}|xox[abeoprs]-[A-Za-z0-9-]{16,}|npm_[A-Za-z0-9]{30,}|glpat-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{30,})"
        ),
        Severidade.CRITICA,
    ),
)

NOME_SENSIVEL = r"(?:[\w.-]*[_.-])?(?:api[_-]?key|apikey|secret(?:[_-]?key)?|[\w-]*token|password|passwd|senha|db_pass)"
ATRIBUICAO = re.compile(rf"""(?i)(?<![\w.-]){NOME_SENSIVEL}["']?\s*(?::=|[:=])\s*(["'])((?:(?!\1).)+)\1""")
ATRIBUICAO_SEM_ASPAS = re.compile(rf"(?i)^\s*(?:export\s+|-\s+)?{NOME_SENSIVEL}\s*[:=]\s*([^\s\"'#]+)")
URL_COM_SENHA = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@\"'<>{}$]+:([^\s/@\"'<>{}$]+)@", re.I)

CANDIDATO_ENTROPIA = re.compile(r"""["']([A-Za-z0-9+=_-]{24,200})["']""")
MARCADORES_EXEMPLO = ("exemplo", "example", "fictici", "fictíci", "placeholder", "changeme", "seu_token", "sua_senha", "your_", "your-", "xxxx", "****")
SEM_ENTROPIA = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "uv.lock", "poetry.lock", "cargo.lock"}
# Um arquivo de bloqueio colado dentro de outro (um diff, por exemplo).
LINHA_DE_INTEGRIDADE = re.compile(r"sha(?:1|256|384|512)-")
# Imagem em base64: PNG, JPEG, GIF e SVG.
INICIO_DE_IMAGEM = ("iVBOR", "R0lGOD", "PHN2Zy")


def mascarar_valor(valor: str) -> str:
    """Preserva apenas pontas curtas do valor para nunca imprimir o segredo."""
    limpo = valor.strip()
    if len(limpo) <= 16:
        return "***"
    return f"{limpo[:3]}***{limpo[-3:]}"


def entropia_shannon(texto: str) -> float:
    """Calcula entropia de Shannon em bits por caractere."""
    if not texto:
        return 0.0
    total = len(texto)
    return -sum((n / total) * math.log2(n / total) for n in (texto.count(c) for c in set(texto)))


def _parece_placeholder(valor: str) -> bool:
    """Olha só o valor: a palavra 'teste' na mesma linha não desculpa um segredo real."""
    return any(m in valor.lower() for m in MARCADORES_EXEMPLO)


def _parece_senha(valor: str, minimo: int) -> bool:
    if len(valor) < minimo or any(c.isspace() for c in valor) or _parece_placeholder(valor):
        return False
    if re.match(r"(?i)^(?:\$|\{|<|%|process\.env|os\.|env\.|https?://|\.{0,2}/|#)", valor) or any(x in valor for x in ("${", "{{", "(", ")", "=>")):
        return False
    return any(c.isdigit() for c in valor) and any(c.isalpha() for c in valor)


def _procurar(linha: str, sem_aspas: bool, entropia: bool) -> tuple[str, str, str, Severidade] | None:
    for regra, titulo, padrao, sev in PADROES_SEGREDOS:
        for m in padrao.finditer(linha):
            if not _parece_placeholder(m.group(0)):
                return regra, titulo, m.group(0), sev
    valores = [m.group(2) for m in ATRIBUICAO.finditer(linha)] + URL_COM_SENHA.findall(linha)
    if sem_aspas:
        valores += ATRIBUICAO_SEM_ASPAS.findall(linha)
    for v in valores:
        if _parece_senha(v, 8):
            return "ESC-SEC-004", "Senha ou token escrito em texto claro", v, Severidade.ALTA
    if entropia and not LINHA_DE_INTEGRIDADE.search(linha):
        for v in CANDIDATO_ENTROPIA.findall(linha):
            if _parece_placeholder(v) or v.startswith(INICIO_DE_IMAGEM):
                continue
            if entropia_shannon(v) >= 4.2 and any(c.isdigit() for c in v) and any(c.isupper() for c in v) and any(c.islower() for c in v):
                return "ESC-SEC-005", "Texto literal de alta entropia", v, Severidade.MEDIA
    return None


def verificar_segredos(caminho: Path, conteudo: str, raiz: Path) -> list[Achado]:
    """Procura credenciais por padrão, atribuição e entropia, sem expor valores reais."""
    achados: list[Achado] = []
    rel = str(caminho.relative_to(raiz)) if caminho.is_relative_to(raiz) else str(caminho)
    sem_aspas = caminho.name.startswith(".env") or caminho.suffix.lower() in {".env", ".ini", ".cfg", ".conf", ".properties", ".yml", ".yaml"}
    entropia = caminho.name.lower() not in SEM_ENTROPIA

    for num, linha in enumerate(conteudo.splitlines(), start=1):
        achado = _procurar(linha, sem_aspas, entropia)
        if not achado:
            continue
        regra, titulo, valor, sev = achado
        achados.append(
            Achado(
                regra_id=regra,
                categoria="segredos",
                severidade=sev,
                arquivo=rel,
                linha=num,
                titulo=titulo,
                detalhe="Possível credencial em arquivo versionado.",
                recomendacao="Se for real, troque na origem, use variável de ambiente ou cofre e limpe o histórico.",
                trecho_mascarado=mascarar_valor(valor),
            )
        )
    return achados
