# `escudo-mcp`

Confere uma pasta antes de publicar: procura **senhas e chaves esquecidas**, **configurações MCP perigosas** e **contatos pessoais expostos**. Nunca imprime o segredo inteiro, só o começo e o fim. Gera relatório em texto, Markdown, JSON e SARIF 2.1.0 (o formato que o GitHub mostra na aba de segurança).

- **Especificação:** [SPEC.md](SPEC.md)
- **Página do projeto:** <https://lucasdoreac.github.io/escudo-mcp/>
- **Portfólio:** <https://lucasdoreac.github.io/>

## Rodar

Precisa de Python 3.11 ou mais novo. Não tem dependência.

```bash
PYTHONPATH=src python3 -m escudo_mcp auditar . --formato markdown --politica escudo-politica.json
```

A política (`escudo-politica.json`) diz o corte de gravidade, os repositórios privados e os `contatos_publicos`: e-mails e telefones publicados de propósito, como o WhatsApp de contato deste autor. Um contato fora da lista continua sendo acusado, mesmo na mesma linha.

Sai com código `2` quando acha algo da gravidade pedida ou maior, e `0` quando não acha. Para o GitHub:

```bash
PYTHONPATH=src python3 -m escudo_mcp auditar . --formato sarif --saida resultado.sarif
```

Testes: `uv run --with pytest pytest -q` (73 testes em 11/12/2026).

## Integração com o Harness²

Em 11/12/2026, o Escudo recusou 12 propostas antes da execução e impediu a gravação de uma lição contaminada no ciclo local do Harness². Rode `./provas/rodar.sh` para repetir os testes e as duas provas sem rede. Os pré-requisitos e o exemplo de uso estão no [guia do Harness²](docs/HARNESS2.md).

## O que procura

| Regra | O que acusa |
|---|---|
| `ESC-SEC-001` | Chave privada (PEM, OpenSSH) |
| `ESC-SEC-002` | Token do GitHub (`ghp_`, `github_pat_` e parecidos) |
| `ESC-SEC-003` | Chave de IA, nuvem ou pagamento (Anthropic, OpenAI, AWS, Google, Slack, Stripe, npm, GitLab, Hugging Face) |
| `ESC-SEC-004` | Senha ou token escrito direto, com ou sem aspas, inclusive em `.env` e em endereço `usuario:senha@` |
| `ESC-SEC-005` | Texto aleatório longo que parece chave (entropia alta) |
| `ESC-MCP-001` | Servidor MCP que chama `bash`, `sh`, `python -c` e parecidos |
| `ESC-MCP-002` | Servidor MCP por `http://` fora do próprio computador |
| `ESC-MCP-003` | Aprovação humana desligada (`autoApprove`, `alwaysAllow`, `*`) |
| `ESC-MCP-004` | Instrução escondida na descrição, em português ou inglês ("ignore as instruções anteriores") |
| `ESC-MCP-005` | `npx` ou `uvx` baixando pacote sem versão fixa |
| `ESC-MCP-006` | Configuração MCP que não abre (antes passava calada) |
| `ESC-PUB-001` | Link para repositório que a política diz ser privado |
| `ESC-PUB-002` | E-mail pessoal |
| `ESC-PUB-003` | Telefone ou link direto de WhatsApp |

## O que foi medido (11/12/2026)

- **25 de 25 defeitos e casos limpos plantados** tiveram o resultado certo. A versão anterior acertava 12 de 21 e deixava passar senha simples e instrução maliciosa em português.
- **43 repositórios públicos reais, 751 arquivos, 4,1 segundos.** A versão anterior dava 711 achados, quase todos alarme falso. Agora são 36: 32 contatos que estão mesmo publicados (vários de propósito, como num currículo) e 4 chaves de exemplo numa demonstração.

## Limites

- Lê arquivos; não roda o servidor MCP nem confere se a chave achada ainda funciona.
- Instrução maliciosa escrita de um jeito novo, sem as frases que a regra conhece, passa.
- Contato publicado de propósito só deixa de ser acusado se estiver em `contatos_publicos` na política.
- Licença [MIT](LICENSE).
