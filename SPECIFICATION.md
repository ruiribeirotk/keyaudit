# KeyAudit — proposta inicial de especificação simplificada

**Estado:** escopo validado pelo aluno; requisito de passphrase ajustado por solicitação do aluno. A especificação define o comportamento esperado e não atesta, por si só, implementação ou validação integral.  
**Versão:** 0.2 — 6 de dezembro de 2026 (suporte à passphrase da chave de conexão).

## 1. Problema e objetivo

Administradores podem ter dificuldade para identificar chaves públicas não reconhecidas nos arquivos de autorização SSH de contas locais Linux.

Propõe-se uma ferramenta de linha de comando (CLI), escrita em Python, que colete autorizações estáticas em `~/.ssh/authorized_keys`, compare os fingerprints SHA256 das chaves encontradas com uma lista de chaves públicas reconhecidas e produza um CSV e um resumo de cobertura. Uma chave desconhecida exige análise humana: sua presença não prova acesso indevido.

A publicação inicial continha somente esta especificação. Após validação do escopo, o desenvolvimento passou a ocorrer incrementalmente. O relato TXT continua sendo um entregável separado.

## 2. Escopo e decisões propostas

- Auditar uma lista explícita de pares servidor/conta local. O aluno fornece as contas-alvo; não haverá descoberta automática de usuários.
- Considerar somente `.ssh/authorized_keys` relativo ao diretório pessoal de cada conta-alvo. O caminho será resolvido a partir do cadastro local de contas do Linux, sem presumir `/home/usuario`.
- Usar o cliente OpenSSH instalado no ambiente executor para coleta remota, sem agente instalado nos servidores. Permitir selecionar uma chave de conexão e desbloqueá-la localmente por passphrase antes da coleta.
- Executar apenas operações de leitura, com credenciais já configuradas e permissões previamente concedidas. Não criar contas, alterar chaves, elevar privilégios automaticamente ou modificar a configuração SSH.
- Comparar a identidade criptográfica das chaves, sem depender dos comentários ou de nomes de pessoas.
- Processar os alvos sequencialmente, com tempo limite finito, continuar após falhas e preservar os resultados obtidos.
- Recomendar um modo local/offline como demonstração principal, com fixtures fictícias e resultados esperados. Esse modo não abre conexões SSH.
- Usar Python 3 e preferencialmente sua biblioteca padrão, reduzindo dependências. A versão mínima deverá ser escolhida e documentada na implementação.

São decisões desta proposta, sujeitas à validação do aluno, e não requisitos adicionais atribuídos ao professor.

## 3. Entradas

| Entrada | Conteúdo proposto |
| --- | --- |
| Inventário de alvos | CSV com `host,port,ssh_user,target_user`: servidor, porta, usuário da conexão e conta local auditada. Cada combinação host/porta/conta-alvo é única. |
| Chaves reconhecidas | Arquivo de texto com uma chave pública OpenSSH por linha; comentários e linhas vazias são permitidos. Uma lista vazia significa que nenhuma chave foi reconhecida previamente. |
| Modo de execução | Remoto ou offline; sem seleção implícita que abra conexões inesperadas. |
| Chave de conexão (opcional) | Caminho local da identidade SSH, selecionado por `--identity`; não integra a lista de chaves reconhecidas nem o inventário. |
| Desbloqueio interativo (opcional) | `--unlock-key` com `--identity`, somente no modo remoto; a passphrase é solicitada diretamente pelo OpenSSH no terminal. |
| Saída | Caminho do CSV a gerar. Recusar sobrescrita acidental sem opção explícita. |
| Fixtures offline | Inventário, chaves reconhecidas, conteúdo fictício de authorized_keys e indicação de resultados de coleta simulados por alvo. |

O usuário da conexão pode diferir da conta auditada, desde que tenha permissão de leitura. As credenciais de conexão não integram o inventário nem o relatório. Valores de entrada devem ser validados e não podem ser interpolados como comandos arbitrários.

O README documenta a sintaxe implementada e a organização das fixtures. Os requisitos abaixo continuam sendo referência para validação de cada incremento.

## 4. Fluxo funcional

1. Validar entradas globais antes da coleta. Inventário inválido ou chave inválida na lista de reconhecidas interrompe a execução com mensagem clara, evitando comparações enganosas.
2. Calcular os fingerprints das chaves reconhecidas, eliminando duplicatas para comparação. No modo remoto, quando solicitado, desbloquear a chave de conexão uma vez antes do início das coletas, usando o fluxo descrito a seguir.
3. Para cada alvo, obter o conteúdo do arquivo pelo cliente SSH ou pela fixture equivalente.
4. Ignorar linhas vazias e comentários. Interpretar linhas de chave pública OpenSSH, incluindo opções anteriores à chave e comentários posteriores.
5. Para cada chave válida, calcular `SHA256:` seguido do SHA256 do blob binário da chave, codificado em Base64 sem preenchimento `=`, no formato de fingerprint OpenSSH. Não calcular o hash da linha textual.
6. Classificar a chave como `reconhecida` ou `desconhecida`, por igualdade de fingerprint.
7. Registrar linhas inválidas e falhas de coleta sem classificá-las como chaves desconhecidas. Prosseguir com os demais alvos e, quando possível, com as demais linhas.
8. Gerar CSV e apresentar resumo ao término, inclusive em execução parcial.

A implementação deverá validar a estrutura da chave, não apenas localizar texto semelhante a Base64. O tratamento de opções deve respeitar campos entre aspas. Formatos não suportados devem ser explicitamente indicados como não processados, sem classificação silenciosa.

### Autenticação com chave protegida por passphrase

- A passphrase protege a chave privada local de conexão. Não é senha da conta remota e não se relaciona com a lista de chaves públicas reconhecidas.
- `--identity` seleciona a chave de conexão. Sem desbloqueio interativo, a coleta pode usar uma chave previamente carregada no agente do operador ou uma identidade utilizável sem interação.
- `--unlock-key` exige `--identity` e terminal interativo. Antes de qualquer conexão, iniciar um agente SSH temporário isolado e executar `ssh-add`, que solicita a passphrase diretamente no terminal sem eco. A aplicação não lê, transmite ao servidor, registra ou persiste a passphrase, nem a recebe por opção de comando, arquivo ou variável de ambiente.
- A chave desbloqueada permanece no agente temporário somente durante a auditoria; encerrar o agente e remover seu socket ao terminar, inclusive em falhas e cancelamento. Não alterar o agente preexistente do operador. Não encaminhar o agente aos servidores.
- Erro, cancelamento ou impossibilidade de desbloqueio impede o início das coletas e resulta em código 2 com mensagem clara. Sem terminal, orientar o carregamento prévio por `ssh-add` em sessão do operador e execução sem `--unlock-key`.
- O tempo de digitação da passphrase pertence à preparação interativa e não consome o timeout por alvo. Depois do desbloqueio, as conexões permanecem não interativas, com limites de tempo, verificação de identidade do servidor e continuidade após falhas.
- A versão simplificada seleciona uma identidade por execução; ambientes com identidades diferentes podem usar execuções separadas ou configuração OpenSSH e agente previamente preparados.
- A saída nunca pode sobrescrever a identidade selecionada. O modo offline não aceita essas opções e não inicia agentes nem solicita passphrase.

## 5. Saídas e cobertura

### CSV

Formato UTF-8, com cabeçalho e escape adequado de campos. Colunas propostas:

`host,port,target_user,path,line_number,fingerprint,status,detail`

- Uma linha por ocorrência de chave válida; ocorrências repetidas permanecem identificáveis por alvo e número de linha.
- Uma linha por linha inválida, com fingerprint vazio e estado `linha_invalida`.
- Uma linha de situação por alvo quando houver arquivo vazio, arquivo ausente, conta inexistente ou falha de coleta, sem inventar uma chave.
- Estados de coleta devem distinguir pelo menos `arquivo_vazio`, `arquivo_ausente`, `conta_inexistente`, `sem_permissao`, `falha_ssh` e `timeout`.
- Não incluir chaves privadas, credenciais, conteúdo integral das linhas ou comentários das chaves. Detalhes devem ser curtos e não expor segredos.

### Resumo no terminal

Apresentar:

- Total de alvos solicitados e quantidades por resultado de coleta.
- Alvos com leitura concluída, inclusive arquivos vazios, e alvos com leitura incompleta ou indisponível.
- Cobertura de coleta: `100 × alvos com leitura concluída / alvos solicitados`. Arquivo ausente ou erro não conta como leitura concluída. Inventário vazio é erro de entrada.
- Total de ocorrências válidas reconhecidas e desconhecidas, total de fingerprints distintos observados e total de linhas inválidas ou não suportadas.
- Proporção reconhecida: `100 × ocorrências reconhecidas / ocorrências válidas`; apresentar “não aplicável” quando não houver chaves válidas.
- Aviso de resultado parcial se houver falha de coleta ou linha não processada.

A cobertura de coleta não equivale à cobertura de interpretação nem à cobertura de todos os acessos SSH do servidor. Arquivo ausente significa ausência naquele caminho observado; falha de leitura não permite concluir ausência de autorizações.

Códigos de saída propostos: `0` para execução completa sem chaves desconhecidas; `1` para execução completa com desconhecidas; `2` para resultado parcial ou erro que impeça execução/geração da saída. O estado de erro tem precedência, e o resumo deve esclarecer a causa.

## 6. Limitações e exclusões

- A ferramenta observa arquivos em um instante; não verifica se uma chave consegue autenticar.
- Não determina proprietário, legitimidade ou comprometimento de uma chave.
- Não interpreta a eficácia das opções de cada autorização, permissões do sistema, políticas de login ou a configuração efetiva do sshd.
- Não cobre caminhos alternativos definidos por `AuthorizedKeysFile`, `AuthorizedKeysCommand`, autoridades certificadoras, certificados SSH, contas de diretórios externos ou outras fontes de autorização. Certificados encontrados devem ser sinalizados como não suportados nesta versão.
- Arquivos podem mudar durante a execução; não se promete uma fotografia atômica de vários servidores.
- Sem banco de dados, interface web, gestão de identidades, revogação de chaves, correção automática, regras adicionais, agendamento ou histórico. O CSV é a saída da execução atual.
- Sem análise de logs, varredura de rede, avaliação de algoritmos fracos ou inferência de risco além da comparação com a lista reconhecida.
- No modo remoto, autenticação, conectividade e verificação da identidade do servidor dependem da configuração OpenSSH do operador. Não desabilitar a verificação de host; usar execução não interativa e limites de tempo.
- Um usuário sem permissão para ler as contas solicitadas produzirá cobertura parcial; isso deve ser visível.

## 7. Demonstração reprodutível e testes propostos

Recomenda-se que outra pessoa consiga demonstrar o processamento sem servidores reais, credenciais, rede ou privilégios administrativos, usando fixtures versionadas com chaves públicas e nomes inteiramente fictícios. O modo offline deve reutilizar o mesmo processamento, comparação e geração de saída do modo remoto, substituindo somente a coleta.

Conjunto mínimo de demonstração: chave reconhecida, chave desconhecida, mesma chave com comentário diferente, ocorrência repetida, arquivo vazio, arquivo ausente, linha inválida e falha simulada seguida de alvo bem-sucedido. Incluir opções de authorized_keys com texto entre aspas.

Critérios de aceitação para a futura implementação:

| Caso | Resultado verificável |
| --- | --- |
| Fingerprint | Coincidir com resultado de referência previamente obtido com OpenSSH para chaves fictícias válidas; a demonstração offline não depende de executar SSH. |
| Comparação | Mesmo blob com comentários diferentes mantém fingerprint e classificação; chave fora da lista é desconhecida. |
| Interpretação | Opções válidas não alteram o fingerprint; entradas inválidas/não suportadas são sinalizadas. |
| Continuidade | Um alvo falha e outro posterior é processado; a saída identifica a falha e o resultado parcial. |
| Cobertura | Para quatro alvos, dois arquivos lidos, um ausente e um timeout: cobertura de coleta de 50%, mesmo que os arquivos lidos estejam vazios. |
| Saída | CSV contém colunas e estados definidos; totais correspondem às ocorrências; códigos de saída seguem as prioridades propostas. |
| Reprodutibilidade | Repetir as mesmas fixtures produz o mesmo CSV e os mesmos totais, com ordenação estável e sem dados variáveis desnecessários. |
| Chave com passphrase | Chave descartável protegida é desbloqueada por OpenSSH em terminal sem eco; nenhuma coleta começa após falha/cancelamento; agente temporário é encerrado após uso. Testes verificam seleção da identidade, execução sem terminal e preservação da chave. |
| Segurança da coleta | Argumentos malformados são rejeitados; teste com cliente simulado verifica timeout e falhas sem depender de servidores reais. |

Prever testes automatizados de interpretação, fingerprints, comparação, saída e continuidade. A coleta remota pode receber teste de integração opcional em ambiente controlado e autorizado. A demonstração offline valida a lógica, mas não comprova integração real com um servidor SSH.

## 8. Adequação à disciplina e entregas futuras

O enunciado fornecido pelo professor é a referência principal. O material de avaliação de artefatos do SBSeg 2026 é referência complementar indicada no enunciado; esta proposta não afirma conformidade integral com seus requisitos.

| Critério | Evidência a produzir após aprovação |
| --- | --- |
| Disponibilidade | Artefato e documentação em repositório público, com dependências e licença apropriada quando aplicável. |
| Funcionalidade | CLI executável, demonstração e testes com resultados verificáveis, incluindo continuidade após falhas. |
| Sustentabilidade | Código pequeno e compreensível, poucas dependências, responsabilidades claras, documentação e testes úteis. |
| Reprodutibilidade | Ambiente e versões documentados, instalação e execução verificadas, fixtures fictícias e resultados esperados. |

A IA deverá apoiar o desenvolvimento incremental, a geração e revisão do README e a revisão crítica final do artefato publicado segundo os quatro critérios. O aluno deverá analisar as respostas, testar, decidir, corrigir e validar; não basta solicitar todo o software em um único prompt.

O futuro README deverá apresentar descrição do problema, motivação, objetivo, funcionalidades, dependências, requisitos de execução, instalação, execução, exemplos, estrutura do repositório, testes, limitações e referências. As instruções deverão refletir execução efetivamente verificada.

O relato TXT é um entregável separado, a ser mantido fora desta publicação inicial. Deverá registrar link do repositório, modelos de IA por etapa, exemplos reais de prompts bons e inadequados e seus refinamentos, decisões humanas, revisão final e ações decorrentes, além de reflexão crítica sobre ganhos, limitações, erros, validação e aprendizados. Não inventar atividades ou resultados ainda não realizados.

Publicar esta proposta não conclui os entregáveis da disciplina.

## 9. Validação pelo aluno

O aluno validou o escopo inicial e solicitou o suporte à passphrase da chave de conexão. Permanecem como referências para revisão de cada incremento:

- O objetivo e o limite a uma lista explícita de contas locais e ao caminho padrão authorized_keys.
- Os formatos de entrada, colunas do CSV, estados, métricas e códigos de saída propostos.
- O modo offline como demonstração principal, mantendo a coleta remota no escopo.
- As limitações declaradas e os critérios de aceitação.
- A sequência de desenvolvimento incremental, documentação, revisão crítica e relato separado.

Alterações futuras de escopo deverão ser explicitadas e validadas pelo aluno. A revisão crítica final do artefato ainda deverá verificar a implementação em relação a esta especificação.

## Referências

- Enunciado da disciplina: `espec-trabalho.txt`, fornecido pelo professor e consultado na elaboração desta proposta.
- Repositório do projeto: https://github.com/ruiribeirotk/keyaudit
- Referência complementar indicada pelo professor: https://doc-artefatos.github.io/sbseg2026/


Referências de autenticação: [ssh-add](https://man.openbsd.org/ssh-add.1) e [ssh-agent](https://man.openbsd.org/ssh-agent.1), documentação oficial OpenSSH.
