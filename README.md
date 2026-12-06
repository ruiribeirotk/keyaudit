# KeyAudit

Ferramenta educacional para identificar chaves públicas SSH não reconhecidas em autorizações estáticas de contas locais Linux. A motivação é tornar visíveis autorizações que precisam de revisão humana, sem modificar os arquivos auditados.

**Estado atual:** primeira versão offline. O escopo foi validado pelo aluno; a coleta remota via OpenSSH ainda será implementada. Consulte [SPECIFICATION.md](SPECIFICATION.md) para o escopo completo. Uma chave desconhecida não comprova comprometimento.

## Funcionalidades disponíveis

- Processamento de authorized_keys fictícios com chaves Ed25519, incluindo opções e comentários.
- Comparação por fingerprint SHA256, CSV por ocorrência e resumo JSON no terminal.
- Cobertura de coleta, contagem de reconhecidas/desconhecidas e indicação de resultado parcial.
- Continuidade após falhas simuladas e linhas inválidas.
- Demonstração determinística sem rede, servidores, credenciais ou privilégios administrativos.

## Requisitos e instalação

Python 3.10 ou superior. Apenas biblioteca padrão; não é necessário instalar pacotes. Validado nesta entrega em Python 3.15.2 no macOS; outras versões e Linux ainda precisam de verificação. OpenSSH não é necessário para executar a demonstração ou os testes. Foi usado apenas para conferir o fingerprint de referência durante o desenvolvimento.

Baixe e extraia o repositório ou clone com Git:

```sh
git clone https://github.com/ruiribeirotk/keyaudit.git
cd keyaudit
python3 --version
```

## Demonstração offline

Execute na raiz do repositório:

```sh
python3 keyaudit.py --offline fixtures/demo --inventory fixtures/demo/inventory.csv --known fixtures/demo/known_keys.pub --output report.csv
```

A demonstração termina com **código 2 de propósito**: inclui arquivo ausente, timeout e linha inválida. O CSV ainda é produzido. Resultado esperado: 6 alvos, 4 leituras concluídas, cobertura de aproximadamente 66,67%, 3 ocorrências reconhecidas, 1 desconhecida, 2 fingerprints distintos e 1 linha inválida. Proporção reconhecida: 75%. O último alvo é processado depois das falhas anteriores.

Compare o CSV com `fixtures/demo/expected_report.csv`. O resumo esperado está em `fixtures/demo/expected_summary.json`; o campo `_known_fingerprint` é metadado de referência, não aparece no resumo da CLI. A referência foi conferida com `ssh-keygen -lf fixtures/demo/known_keys.pub -E sha256`.

O programa recusa sobrescrever uma saída existente. Para repetir a demonstração com o mesmo caminho, acrescente `--overwrite`. Não é permitido usar como saída o inventário, a lista reconhecida ou arquivos dentro da pasta de fixtures.

## Entradas e resultados

O inventário CSV tem cabeçalho `host,port,ssh_user,target_user`. Cada host/porta/conta-alvo deve ser único. Os nomes `.example` da demonstração são fictícios e nunca são acessados.

Na pasta offline, `1.json`, `2.json` etc. correspondem à ordem das linhas do inventário. Cada arquivo contém `status` e, para `ok`, o campo textual `content` com o authorized_keys simulado. Falhas simuladas aceitas: `arquivo_ausente`, `conta_inexistente`, `sem_permissao`, `falha_ssh` e `timeout`. Fixture ilegível ou inválida resulta em `falha_fixture` e processamento dos próximos alvos.

A lista reconhecida contém uma chave pública Ed25519 por linha. Linhas vazias e comentários são ignorados. Entrada reconhecida inválida ou não suportada impede a execução; lista vazia é permitida.

O CSV UTF-8 apresenta `host,port,target_user,path,line_number,fingerprint,status,detail`. O caminho `~/.ssh/authorized_keys` representa o local lógico da coleta simulada. Não são gravados comentários ou blobs das chaves. Repetições contam como ocorrências separadas. Linhas inválidas e formatos não suportados não contam como chaves desconhecidas.

Cobertura = leituras concluídas / alvos solicitados × 100. Arquivo vazio conta como lido; arquivo ausente e falhas não contam. Um arquivo contendo somente comentários tem leitura concluída e zero ocorrências. A proporção reconhecida usa apenas ocorrências válidas; `null` significa não aplicável. Cobertura não mede a totalidade dos acessos SSH possíveis.

Códigos de saída:

| Código | Significado |
| --- | --- |
| 0 | Execução completa, sem desconhecidas. |
| 1 | Execução completa, com desconhecidas. |
| 2 | Resultado parcial ou erro de entrada/saída; prevalece sobre desconhecidas. |

## Testes

```sh
python3 -m unittest discover -s tests -v
```

Os testes verificam fingerprint de referência, opções com espaços entre aspas, comentários, repetição, estruturas inválidas, formatos não suportados, cobertura de 50%, códigos de saída, continuidade após falha, saída esperada e recusa de sobrescrita. Os testes não abrem conexões e escrevem resultados temporários fora do repositório.

## Estrutura

- `keyaudit.py`: CLI, interpretação, comparação, coleta simulada e relatório.
- `fixtures/demo/`: entradas inteiramente fictícias e resultados esperados; nenhuma chave privada.
- `tests/test_keyaudit.py`: testes automatizados.
- `SPECIFICATION.md`: proposta de referência cujo escopo foi validado pelo aluno.

## Limitações e próximas etapas

Esta entrega aceita somente `ssh-ed25519`, validando a estrutura binária e o tamanho da chave pública; não comprova validade matemática ou possibilidade de autenticação. RSA, ECDSA, chaves de hardware e certificados são sinalizados como não suportados. As opções são separadas para localizar a chave; sua semântica não é avaliada.

A coleta SSH, a resolução real do diretório pessoal e os testes de integração remota permanecem pendentes. Não há banco, web, gestão de identidades, regras de risco ou histórico. O modo offline verifica a lógica e o comportamento após falhas simuladas, sem comprovar a integração com servidores reais.

O desenvolvimento é incremental e assistido por IA. O aluno é responsável pela validação. A revisão crítica final segundo disponibilidade, funcionalidade, sustentabilidade e reprodutibilidade será realizada após a implementação completa; o relato TXT será entregue separadamente. Esta versão não conclui o trabalho da disciplina. A licença de distribuição ainda deverá ser decidida pelo autor.

## Referências

- [Formato authorized_keys — documentação OpenSSH](https://man.openbsd.org/sshd.8#AUTHORIZED_KEYS_FILE_FORMAT)
- [Fingerprints com ssh-keygen](https://man.openbsd.org/ssh-keygen.1)
- [Formato de chave Ed25519 no SSH — RFC 8709](https://www.rfc-editor.org/rfc/rfc8709.html)
- [Avaliação de artefatos SBSeg 2026](https://doc-artefatos.github.io/sbseg2026/)
- Enunciado da disciplina fornecido pelo professor, não incluído nesta publicação.
