# KeyAudit

Ferramenta educacional para identificar chaves públicas SSH não reconhecidas em autorizações estáticas de contas locais Linux. A motivação é tornar visíveis autorizações que precisam de revisão humana, sem modificar os arquivos auditados.

**Estado atual:** versão incremental com modo offline e coleta remota via OpenSSH. O escopo foi validado pelo aluno; a integração com servidor SSH real ainda não foi verificada. Consulte [SPECIFICATION.md](SPECIFICATION.md) para o escopo completo. Uma chave desconhecida não comprova comprometimento.

## Funcionalidades disponíveis

- Processamento de authorized_keys fictícios com chaves Ed25519, incluindo opções e comentários.
- Comparação por fingerprint SHA256, CSV por ocorrência e resumo JSON no terminal.
- Cobertura de coleta, contagem de reconhecidas/desconhecidas e indicação de resultado parcial.
- Continuidade após falhas de coleta e linhas inválidas.
- Coleta somente de leitura do authorized_keys de contas locais Linux, com verificação de host e timeout.
- Demonstração determinística sem rede, servidores, credenciais ou privilégios administrativos.

## Requisitos e instalação

Python 3.10 ou superior. Apenas biblioteca padrão; não é necessário instalar pacotes. Validado nesta entrega em Python 3.15.2 no macOS; outras versões e Linux ainda precisam de verificação. OpenSSH não é necessário para executar a demonstração ou os testes. Foi usado para conferir o fingerprint de referência durante o desenvolvimento. Para o modo remoto: executor macOS/Linux, cliente OpenSSH 8.7 ou superior, servidor Linux com shell POSIX, `cat` e cadastro local em `/etc/passwd`. A versão mínima declarada do cliente ainda precisa de teste; o comportamento do cliente foi verificado por simulação nesta entrega.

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

## Coleta remota via SSH

Use somente servidores e contas que você tem autorização para auditar. Prepare previamente o inventário e a lista de chaves públicas reconhecidas. O arquivo de inventário tem o mesmo formato do modo offline; o inventário de demonstração contém hosts fictícios e não serve para uma coleta real.

A autenticação deve estar configurada no cliente OpenSSH, por exemplo com chave já disponível no agente local e uma entrada em `~/.ssh/config`. A identidade do servidor deve ter sido verificada e registrada em `known_hosts` por um procedimento confiável. O programa mantém `StrictHostKeyChecking=yes` e não pede senhas nem confirmações interativas. Não é necessário copiar credenciais para o inventário ou para este repositório.

```sh
python3 keyaudit.py --remote --inventory meus_alvos.csv --known minhas_chaves.pub --output auditoria.csv --timeout 15
```

Esse comando é um exemplo para entradas do operador, não uma demonstração já executada em servidor real. `--remote` e `--offline` são mutuamente exclusivos; um deles é obrigatório. `--timeout` é um inteiro positivo e limita a coleta completa por alvo (padrão: 15 segundos), inclusive autenticação e execução remota. Quando expira, o cliente e os processos no seu grupo são encerrados; os próximos alvos continuam.

O usuário `ssh_user` deve ter permissão de leitura do arquivo de `target_user` e de travessia dos diretórios. O coletor não usa `sudo`. Lê a entrada de `target_user` em `/etc/passwd`, usa o diretório pessoal informado ali e consulta somente `.ssh/authorized_keys`. Não consulta LDAP/NSS nem outros caminhos de autorização. Um pequeno script de leitura é enviado pela entrada padrão do SSH, sem instalar arquivos no servidor.

Nomes de usuário aceitos: letras ASCII, dígitos, `_`, `.`, `-` e `$` final, sem `.` ou `-` inicial. Hosts aceitam nomes, aliases SSH ou IPs (IPv6 sem colchetes); não aceitam URI, usuário embutido, espaços ou comandos. A configuração SSH local continua responsável por chaves, aliases e eventuais saltos, e deve ser confiável. Encaminhamentos de agente, X11 e portas, comandos locais e multiplexação são desabilitados nesta execução. Atualização automática de chaves de host também é desabilitada.

Resultados remotos adicionais:

| Estado | Significado |
| --- | --- |
| `arquivo_ausente` | `.ssh` ou authorized_keys ausente no caminho consultado. |
| `conta_inexistente` | Conta não encontrada no cadastro local. |
| `sem_permissao` | Não foi possível atravessar os diretórios ou ler o arquivo. |
| `falha_leitura` | A leitura falhou; eventual conteúdo parcial é descartado, ou conteúdo recebido não era UTF-8. |
| `falha_coleta` | Cadastro/caminho inesperado, objeto que não é arquivo regular ou resposta sem confirmação do coletor. |
| `falha_ssh` | Cliente indisponível, falha de conexão, autenticação, identidade do host ou outro erro SSH. |
| `timeout` | Limite total por alvo atingido. |

O CSV mostra o caminho lógico `~/.ssh/authorized_keys`; o diretório real é resolvido no servidor. Falhas não são inferidas por mensagens traduzidas do SSH. Os diagnósticos brutos do servidor não são publicados no CSV; por isso `falha_ssh` não distingue autenticação de conectividade. Nenhuma falha é interpretada como ausência de chaves. Uma resposta sem o marcador esperado do script nunca é tratada como arquivo vazio.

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

Os testes verificam fingerprint de referência, opções com espaços entre aspas, comentários, repetição, estruturas inválidas, formatos não suportados, cobertura de 50%, códigos de saída, continuidade após falha, saída esperada e recusa de sobrescrita. Os testes não abrem conexões e escrevem resultados temporários fora do repositório. Há também um cliente SSH executável simulado para verificar argumentos, conteúdo enviado, estados de erro, timeout real do subprocesso e continuidade. O script remoto é executado localmente com cadastro e diretórios fictícios para verificar a resolução do diretório pessoal, arquivo vazio/ausente e permissões. Testes de permissão são omitidos quando executados como root.

## Estrutura

- `keyaudit.py`: CLI, interpretação, comparação, coleta simulada e relatório.
- `fixtures/demo/`: entradas inteiramente fictícias e resultados esperados; nenhuma chave privada.
- `tests/test_keyaudit.py`: testes do processamento offline.
- `tests/test_ssh.py`: testes da coleta remota com cliente simulado e script local.
- `SPECIFICATION.md`: proposta de referência cujo escopo foi validado pelo aluno.

## Limitações e próximas etapas

Esta entrega aceita somente `ssh-ed25519`, validando a estrutura binária e o tamanho da chave pública; não comprova validade matemática ou possibilidade de autenticação. RSA, ECDSA, chaves de hardware e certificados são sinalizados como não suportados. As opções são separadas para localizar a chave; sua semântica não é avaliada.

Os testes de integração com servidor SSH real permanecem pendentes. Não foram usados servidores ou credenciais reais nesta entrega. O teste com cliente simulado não comprova interoperabilidade com um sshd real. Falhas ao consultar diretórios superiores ao home podem resultar em `falha_coleta`, pois nem sempre é possível distinguir ausência de restrições de acesso. A execução não representa uma fotografia atômica: arquivos podem mudar durante a leitura. Não há banco, web, gestão de identidades, regras de risco ou histórico. O modo offline verifica a lógica e o comportamento após falhas simuladas, sem comprovar a integração com servidores reais.

O desenvolvimento é incremental e assistido por IA. O aluno é responsável pela validação. A revisão crítica final segundo disponibilidade, funcionalidade, sustentabilidade e reprodutibilidade será realizada após a implementação completa; o relato TXT será entregue separadamente. Esta versão não conclui o trabalho da disciplina. A licença de distribuição ainda deverá ser decidida pelo autor.

## Referências

- [Formato authorized_keys — documentação OpenSSH](https://man.openbsd.org/sshd.8#AUTHORIZED_KEYS_FILE_FORMAT)
- [Fingerprints com ssh-keygen](https://man.openbsd.org/ssh-keygen.1)
- [Formato de chave Ed25519 no SSH — RFC 8709](https://www.rfc-editor.org/rfc/rfc8709.html)
- [Avaliação de artefatos SBSeg 2026](https://doc-artefatos.github.io/sbseg2026/)
- Enunciado da disciplina fornecido pelo professor, não incluído nesta publicação.
