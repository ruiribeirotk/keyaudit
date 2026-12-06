# KeyAudit

Ferramenta educacional para identificar chaves públicas SSH não reconhecidas em autorizações estáticas de contas locais Linux. A motivação é tornar visíveis autorizações que precisam de revisão humana, sem modificar os arquivos auditados.

**Estado atual:** versão incremental com modo offline e coleta remota via OpenSSH. O escopo foi validado pelo aluno, que relatou integração bem-sucedida com dois servidores reais no GCP executando Ubuntu 26.04 LTS, usando chave protegida por passphrase. Consulte [SPECIFICATION.md](SPECIFICATION.md) para o escopo completo. Uma chave desconhecida não comprova comprometimento.

## Funcionalidades disponíveis

- Processamento de authorized_keys fictícios com chaves Ed25519, incluindo opções e comentários.
- Comparação por fingerprint SHA256, CSV por ocorrência e resumo JSON no terminal.
- Cobertura de coleta, contagem de reconhecidas/desconhecidas e indicação de resultado parcial.
- Continuidade após falhas de coleta e linhas inválidas.
- Coleta somente de leitura do authorized_keys de contas locais Linux, com verificação de host e timeout.
- Demonstração determinística sem rede, servidores, credenciais ou privilégios administrativos.

## Requisitos e instalação

Python 3.10 ou superior. Apenas biblioteca padrão; não é necessário instalar pacotes. Os testes automatizados foram executados em Python 3.15.2 no macOS. O aluno também relatou coleta bem-sucedida em servidores Ubuntu 26.04 LTS; isso não estabelece a versão de Python no executor nem valida todas as versões de Linux. OpenSSH não é necessário para executar a demonstração offline ou os testes principais. O teste adicional de desbloqueio real requer `ssh-keygen`, `ssh-agent`, `ssh-add` e acesso a um terminal; é omitido quando essas ferramentas não estão instaladas. Foi usado para conferir o fingerprint de referência durante o desenvolvimento. Para o modo remoto: executor macOS/Linux, cliente OpenSSH 8.7 ou superior, servidor Linux com shell POSIX, `cat` e cadastro local em `/etc/passwd`. A versão mínima declarada do cliente ainda precisa de teste; o comportamento do cliente foi verificado por simulação nesta entrega.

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

O CSV é preparado em arquivo temporário no diretório de destino e publicado somente após a escrita completa. Em caso de falha de escrita, uma saída anterior é preservada e o temporário é removido. O programa recusa sobrescrever uma saída existente. Para repetir a demonstração com o mesmo caminho, acrescente `--overwrite`. Não é permitido usar como saída o inventário, a lista reconhecida ou arquivos dentro da pasta de fixtures.

## Coleta remota via SSH

Use somente servidores e contas que você tem autorização para auditar. Prepare previamente o inventário e a lista de chaves públicas reconhecidas. O arquivo de inventário tem o mesmo formato do modo offline; o inventário de demonstração contém hosts fictícios e não serve para uma coleta real.

A autenticação deve estar configurada no cliente OpenSSH, por exemplo com chave já disponível no agente local e uma entrada em `~/.ssh/config`. A identidade do servidor deve ter sido verificada e registrada em `known_hosts` por um procedimento confiável. O programa mantém `StrictHostKeyChecking=yes`. As coletas não pedem senha da conta remota nem confirmação da identidade do servidor. Para uma chave protegida por passphrase, use a preparação descrita a seguir. Não é necessário copiar credenciais para o inventário ou para este repositório.

```sh
python3 keyaudit.py --remote --inventory meus_alvos.csv --known minhas_chaves.pub --output auditoria.csv --timeout 15
```

### Chave de conexão protegida por passphrase

Selecione o arquivo da sua chave **privada de conexão** com `--identity`. Ele é diferente do arquivo de chaves públicas reconhecidas passado em `--known`. Execute no Terminal do Mac ou Linux:

```sh
python3 keyaudit.py --remote --inventory meus_alvos.csv --known minhas_chaves.pub --output auditoria.csv --identity ~/.ssh/id_ed25519 --unlock-key --timeout 15
```

Antes de conectar aos alvos, o KeyAudit inicia um `ssh-agent` temporário e chama `ssh-add`. O próprio OpenSSH pede a passphrase no terminal, sem exibir o que você digita. Ela não passa pelo código Python, CSV, inventário ou argumentos. Não envie sua passphrase ao chat e não a inclua em arquivos do projeto.

Após o desbloqueio, a mesma identidade é reutilizada durante a execução; não há um pedido de passphrase para cada alvo. `ssh-add` pode permitir novas tentativas se a passphrase estiver incorreta. Se o desbloqueio falhar ou for cancelado, nenhuma coleta começa, e o programa retorna código 2. O agente temporário é encerrado ao sair, inclusive em erros, e o agente já existente do operador não é alterado. A chave privada original não é modificada.

A opção `--unlock-key` requer `--identity`, `ssh-agent`, `ssh-add` e um terminal interativo. O tempo gasto digitando a passphrase não faz parte do timeout por alvo. A coleta seguinte mantém `BatchMode=yes`, timeout e verificação de host. O agente não é encaminhado ao servidor.

Se estiver executando sem terminal interativo, carregue a identidade previamente na sua sessão:

```sh
ssh-add ~/.ssh/id_ed25519
python3 keyaudit.py --remote --inventory meus_alvos.csv --known minhas_chaves.pub --output auditoria.csv --identity ~/.ssh/id_ed25519 --timeout 15
```

Essa alternativa requer um agente previamente ativo e acessível pela sessão do programa; sua duração e remoção ficam sob controle do operador. Sem `--identity` e sem `--unlock-key`, o comportamento anterior, baseado na configuração OpenSSH do operador, é preservado. `--identity` também funciona sem desbloqueio quando a chave é utilizável sem interação. Configurações locais podem adicionar outras identidades; `IdentitiesOnly=yes` limita a seleção às identidades explicitamente configuradas.

Essas opções não são aceitas no modo offline. Uma identidade é selecionada por execução; use execuções separadas se os servidores exigirem chaves diferentes. A saída não pode substituir o arquivo da identidade selecionada.

Os comandos acima são exemplos de uso com entradas do operador; o teste real relatado está descrito na seção de validação abaixo. `--remote` e `--offline` são mutuamente exclusivos; um deles é obrigatório. `--timeout` é um inteiro positivo e limita a coleta completa por alvo (padrão: 15 segundos), inclusive autenticação e execução remota. Quando expira, o cliente e os processos no seu grupo são encerrados; os próximos alvos continuam.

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

Os testes verificam fingerprint de referência, opções com espaços entre aspas, comentários, repetição, estruturas inválidas, formatos não suportados, cobertura de 50%, códigos de saída, continuidade após falha, saída esperada e recusa de sobrescrita. Os testes não abrem conexões e escrevem resultados temporários fora do repositório. O teste de autenticação cria uma chave Ed25519 descartável protegida por uma passphrase exclusiva de teste, usa um pseudoterminal para responder ao OpenSSH e verifica que o segredo não aparece na saída e que o socket do agente foi removido. Nenhuma identidade real do operador é carregada. Em ambientes que bloqueiam `/dev/tty` ou sockets de agente, essa integração deve ser executada em um terminal com acesso a esses recursos. Há também um cliente SSH executável simulado para verificar argumentos, conteúdo enviado, estados de erro, timeout real do subprocesso e continuidade. O script remoto é executado localmente com cadastro e diretórios fictícios para verificar a resolução do diretório pessoal, arquivo vazio/ausente e permissões. Testes de permissão são omitidos quando executados como root.

### Validação em servidores reais relatada pelo aluno

O aluno informou ter testado o KeyAudit em **dois servidores no Google Cloud Platform (GCP), executando Ubuntu 26.04 LTS**, com **chave SSH de conexão protegida por passphrase**. Relatou CSV e resumo conforme esperado e **nenhuma falha de coleta**.

Esta é uma evidência de integração relatada pelo aluno, complementar aos testes automatizados executados durante o desenvolvimento. Não foram fornecidos o comando exato, versões de Python/OpenSSH, quantidade de contas auditadas ou relatórios para inspeção independente. Não se presume o uso específico de `--unlock-key` nem cobertura de cenários de erro nesse teste real. IPs, nomes de contas, credenciais e dados reais da auditoria não foram publicados.

## Estrutura

- `keyaudit.py`: CLI, interpretação, comparação, coleta simulada e relatório.
- `fixtures/demo/`: entradas inteiramente fictícias e resultados esperados; nenhuma chave privada.
- `tests/test_keyaudit.py`: testes do processamento offline.
- `tests/test_ssh.py`: testes da coleta remota com cliente simulado e script local.
- `tests/test_auth.py`: seleção da identidade, falhas de desbloqueio, limpeza do agente e integração local com chave descartável protegida por passphrase.
- `tests/test_regressions.py`: regressões encontradas na revisão crítica.
- `SPECIFICATION.md`: proposta de referência cujo escopo foi validado pelo aluno.

## Limitações e próximas etapas

Esta entrega aceita somente `ssh-ed25519`, validando a estrutura binária e o tamanho da chave pública; não comprova validade matemática ou possibilidade de autenticação. RSA, ECDSA, chaves de hardware e certificados são sinalizados como não suportados. As opções são separadas para localizar a chave; sua semântica não é avaliada.

A integração com dois servidores Ubuntu 26.04 LTS no GCP foi relatada pelo aluno, conforme a seção de validação. Casos de falha em servidores reais e outras distribuições ainda não têm validação registrada. Os testes automatizados continuam sem usar servidores ou credenciais reais; testes com cliente simulado não substituem essa evidência de integração. Falhas ao consultar diretórios superiores ao home podem resultar em `falha_coleta`, pois nem sempre é possível distinguir ausência de restrições de acesso. A execução não representa uma fotografia atômica: arquivos podem mudar durante a leitura. Não há banco, web, gestão de identidades, regras de risco ou histórico. O modo offline verifica a lógica e o comportamento após falhas simuladas, sem comprovar a integração com servidores reais.

O desenvolvimento é incremental e assistido por IA. O aluno é responsável pela validação. A revisão crítica por IA segundo disponibilidade, funcionalidade, sustentabilidade e reprodutibilidade está registrada abaixo; o relato TXT e a análise final do aluno continuam pendentes. Esta versão não conclui o trabalho da disciplina. A licença MIT foi escolhida pelo aluno e está disponível em [LICENSE](LICENSE).

## Revisão crítica por IA — 6 de dezembro de 2026

Revisão conduzida no Codex a pedido do aluno, a partir do estado do repositório no commit `d1b8e2c004cd4244f30c34873fed6a371d0c26f6102ea0cad6397c0a4f62c9db`. Foram inspecionados código, especificação, documentação, testes e fixtures. O enunciado da disciplina e seus quatro critérios orientam esta análise; ela não atribui selos nem declara certificação de conformidade integral com o SBSeg.

### Avaliação por critério

| Critério | Evidências e avaliação | Pendências ou limites |
| --- | --- | --- |
| Disponibilidade | Repositório público acessível, código, README, especificação, exemplos fictícios e testes versionados. | Pendência de licença resolvida após a revisão: o aluno escolheu MIT e o texto foi incluído em `LICENSE`. |
| Funcionalidade | Comparação SHA256, CSV, cobertura, continuidade, timeout e desbloqueio de chave cobertos por testes; integração com dois servidores Ubuntu 26.04 LTS no GCP relatada pelo aluno. | Suporte restrito a Ed25519; falhas em servidores reais e outras distribuições não foram verificadas nesta revisão. |
| Sustentabilidade | Biblioteca padrão, funções separadas para coleta e processamento, escopo pequeno, limitações e comportamento documentados, testes de regressão. | Código e testes foram revisados pela mesma IA que apoiou o desenvolvimento. A análise e responsabilidade finais continuam com o aluno. |
| Reprodutibilidade | Demonstração offline executada em diretório temporário sem entradas locais; CSV e resumo coincidiram com as referências. Suíte final com 27 testes passando em Python 3.15.2/macOS, incluindo chave descartável protegida. | Versões mínimas Python 3.10/OpenSSH 8.7 não foram executadas diretamente. O teste de passphrase requer ferramentas OpenSSH e acesso a pseudoterminal e socket de agente. |

### Problemas encontrados e ações realizadas

| Achado | Efeito observado ou identificado | Correção e verificação |
| --- | --- | --- |
| Tipo inválido no campo `status` da fixture | Um JSON com `status: []` provocava `TypeError` e interrompia os alvos seguintes. Problema reproduzido durante a revisão. | Validar que o estado é texto; registrar `falha_fixture` e continuar. Testes incluem lista, objeto, nulo, número e booleano, seguidos de alvo válido. |
| Cancelamento durante coleta SSH | O cliente era iniciado em grupo próprio, mas `KeyboardInterrupt` não acionava o encerramento desse grupo, podendo deixar a coleta ativa. | Encerrar o grupo e recolher o processo antes de propagar o cancelamento; teste verifica o encerramento e a propagação. |
| Sobrescrita direta do CSV | Com `--overwrite`, abrir a saída truncava o relatório anterior antes de concluir a escrita. | Escrever temporário no mesmo diretório e publicar de forma atômica. Testes simulam falha de escrita e criação concorrente da saída, verificando preservação e limpeza. |
| Arquivos reais junto aos exemplos locais | O projeto permite ao operador manter inventário e relatório reais na pasta de trabalho. | Acrescentar exclusões específicas ao `.gitignore` para `meus_alvos.csv`, `minhas_chaves.pub` e `auditoria*.csv`. Outros nomes continuam exigindo atenção do operador antes de publicar. |

### Resultado e decisões de escopo

Após as correções, os **27 testes passaram**, sem testes omitidos nessa execução. Uma reprodução adicional, em diretório limpo com cópia apenas do programa e fixtures públicas, confirmou CSV byte a byte e igualdade dos totais esperados. O código de saída 2 da demonstração é esperado por incluir falhas simuladas. A sintaxe também foi aceita pela gramática Python 3.10; isso não substitui execução no interpretador mínimo declarado.

A revisão considera o artefato funcional para o escopo educacional documentado, com evidências de reprodução offline e integração relatada pelo aluno. Após a revisão, o aluno escolheu a licença MIT, publicada em `LICENSE`. Permanecem pendentes a verificação das versões mínimas, a consolidação do relato TXT e a validação das conclusões pelo aluno.

Foram mantidos um único programa pequeno, suporte Ed25519 e ausência de banco, web ou histórico. Não se propõem novos algoritmos, plataforma ou infraestrutura de testes remotos obrigatória, pois ampliariam o escopo validado. O relato final deverá registrar os achados, as correções e a avaliação do aluno sobre estas decisões, além da identificação dos modelos usados nas etapas do trabalho.

## Licença

Distribuído sob a [licença MIT](LICENSE). Copyright (c) 2026 Rui Ribeiro. A escolha foi feita pelo aluno após comparação das opções de licenciamento.

## Referências

- [Formato authorized_keys — documentação OpenSSH](https://man.openbsd.org/sshd.8#AUTHORIZED_KEYS_FILE_FORMAT)
- [Fingerprints com ssh-keygen](https://man.openbsd.org/ssh-keygen.1)
- [Formato de chave Ed25519 no SSH — RFC 8709](https://www.rfc-editor.org/rfc/rfc8709.html)
- [Avaliação de artefatos SBSeg 2026](https://doc-artefatos.github.io/sbseg2026/)
- Enunciado da disciplina fornecido pelo professor, não incluído nesta publicação.

- [Desbloqueio de identidades com ssh-add](https://man.openbsd.org/ssh-add.1)
- [Agente de autenticação ssh-agent](https://man.openbsd.org/ssh-agent.1)
