# Especificação · `escudo-mcp`

## 1. Objetivo

Conferir uma pasta antes de publicar e barrar três tipos de erro: segredo esquecido, configuração MCP perigosa e contato pessoal exposto. O relatório nunca mostra o segredo inteiro.

## 2. Fluxo

```text
pasta ou arquivo ─┬─▶ segredos.py     padrões de provedor, atribuição, endereço com senha, entropia
                  ├─▶ mcp_auditor.py  shell direto, http sem TLS, autoaprovação, instrução escondida,
                  │                   pacote sem versão, manifesto ilegível
                  └─▶ publicacao.py   e-mail, telefone, link para repositório privado da política
                            │
                            ▼
                      relatorio.py    texto · Markdown · JSON · SARIF 2.1.0 ─▶ código 0 ou 2
```

## 3. Requisitos e testes que os provam

Os testes ficam em `tests/test_escudo.py` e `tests/test_propostas.py`.

| Código | Requisito | Teste |
|---|---|---|
| `RF-01` | Achar chaves e senhas por padrão de provedor, atribuição (com e sem aspas), endereço `usuario:senha@` e entropia, e gravar só o trecho mascarado. | `test_detecta_segredo_e_mascara_sem_vazar`, `test_bloqueia_segredo`, `test_endereco_do_relatorio_nao_vaza_segredo` |
| `RF-02` | Auditar configurações MCP em JSON e TOML: shell direto, `http://` fora do computador, autoaprovação, instrução escondida em português ou inglês, `npx`/`uvx` sem versão. Manifesto que não abre vira achado. | `test_audita_manifesto_mcp_inseguro`, `test_bloqueia_mcp`, `test_audita_todas_as_ferramentas`, `test_manifesto_ilegivel_nao_passa_calado` |
| `RF-03` | Acusar e-mail, telefone e link para repositório privado declarado na política. | `test_detecta_link_privado_e_gera_sarif` |
| `RF-04` | Gerar SARIF 2.1.0 e sair com `2` quando houver achado igual ou acima do corte (`--falhar-em`). | `test_detecta_link_privado_e_gera_sarif`, `test_cli_bloqueia_quando_excede_corte` |
| `RF-05` | Não acusar o que é normal: hash de integridade, UUID, `https`, `localhost`, arquivos de trava de pacote. | `test_nao_acusa_o_que_e_normal` |
| `RF-06` | Não zerar a auditoria por engano nem aceitar alvo que não existe. | `test_pasta_com_nome_ignorado_acima_do_alvo_nao_zera_a_auditoria`, `test_alvo_inexistente_e_erro` |
| `RF-07` | Recusar propostas com padrões conhecidos antes da execução e auditar a árvore e a lição antes de gravar na biblioteca do Harness². | `test_recusa_sem_repetir_conteudo`, `test_aceita_script_de_calculo`, `provas/ciclo.py` |

## 4. Requisitos não funcionais

- Só biblioteca padrão do Python 3.11 ou mais novo.
- Nenhum segredo inteiro vai para terminal, arquivo ou SARIF.

## 5. Medições

| Data | O que | Resultado |
|---|---|---|
| 11/12/2026 | 25 defeitos e casos limpos plantados (tokens de seis provedores, senha simples, `.env`, chave PEM, MCP com shell, http, injeção em português e inglês, `npx` sem versão, autoaprovação, cinco casos limpos) | 25 certos. Versão anterior: 12 de 21. |
| 11/12/2026 | 43 repositórios públicos do autor, 751 arquivos | 36 achados em 4,1 s: 32 contatos publicados de fato, 4 chaves de exemplo. Versão anterior: 711 achados, quase todos falsos. |

Em 11/12/2026, a prova com o Harness² fez 16 execuções locais, recusou 12 propostas e confirmou uma lição gravada e uma recusada. Consulte o [alcance da integração](docs/HARNESS2.md).

## 6. Limites

- Análise de arquivo: não roda o servidor MCP, não observa rede e não confere se a chave achada ainda vale.
- Instrução maliciosa escrita de forma nova, sem frases que a regra conhece, passa.
- Contato publicado de propósito só deixa de ser acusado se estiver em `contatos_publicos` na política (teste `test_contato_publicado_de_proposito_so_passa_se_estiver_na_politica`).

## 7. Páginas

- Projeto: <https://lucasdoreac.github.io/escudo-mcp/>
- Portfólio: <https://lucasdoreac.github.io/trabalho/escudo-mcp/>
