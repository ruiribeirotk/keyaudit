"""KeyAudit: auditoria offline ou via cliente OpenSSH, sem pacotes externos."""
import argparse
import base64
import binascii
import csv
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import signal
import struct
import subprocess
import sys
import tempfile
import time

COLUMNS = ['host', 'port', 'target_user', 'path', 'line_number',
           'fingerprint', 'status', 'detail']
ERRORS = {'arquivo_ausente', 'conta_inexistente', 'sem_permissao',
          'falha_ssh', 'timeout'}


class UnsupportedKey(ValueError):
    """Formato fora do suporte atual."""


def fingerprint(line):
    """Retorna fingerprint de uma chave Ed25519 estruturalmente válida."""
    if not line.strip() or line.lstrip().startswith('#'):
        return None
    # Comentários não precisam ter aspas balanceadas. Ler somente os campos
    # necessários: opções (se presentes), tipo e blob.
    parts = []
    quoted = escaped = False
    token = []
    for char in line.strip() + ' ':
        if escaped:
            token.append(char)
            escaped = False
        elif char == '\\':
            token.append(char)
            escaped = True
        elif char == '"':
            token.append(char)
            quoted = not quoted
        elif char.isspace() and not quoted:
            if token:
                parts.append(''.join(token))
                token = []
                offset = 0 if parts[0].startswith(('ssh-', 'ecdsa-', 'sk-')) else 1
                if len(parts) == offset + 2:
                    break
        else:
            token.append(char)
    if quoted or escaped:
        raise ValueError('aspas ou escape incompleto')
    offset = 0 if parts and parts[0].startswith(('ssh-', 'ecdsa-', 'sk-')) else 1
    if len(parts) < offset + 2:
        raise ValueError('tipo ou blob ausente')
    kind, encoded = parts[offset:offset + 2]
    if kind != 'ssh-ed25519':
        raise UnsupportedKey('versão atual aceita somente ssh-ed25519')
    try:
        blob = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError('Base64 inválido') from exc
    cursor = 0

    def read_string():
        nonlocal cursor
        if cursor + 4 > len(blob):
            raise ValueError('blob truncado')
        size = struct.unpack('>I', blob[cursor:cursor + 4])[0]
        cursor += 4
        if cursor + size > len(blob):
            raise ValueError('blob truncado')
        value = blob[cursor:cursor + size]
        cursor += size
        return value

    if read_string() != b'ssh-ed25519' or len(read_string()) != 32 or cursor != len(blob):
        raise ValueError('estrutura Ed25519 inválida')
    return 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')


def load_known(path):
    known = set()
    for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
        try:
            value = fingerprint(line)
        except ValueError as exc:
            raise ValueError(f'lista de reconhecidas: linha {number}: {exc}') from exc
        if value:
            known.add(value)
    return known


def load_inventory(path):
    with path.open(encoding='utf-8', newline='') as source:
        reader = csv.DictReader(source)
        if reader.fieldnames != ['host', 'port', 'ssh_user', 'target_user']:
            raise ValueError('cabeçalho do inventário inválido')
        targets, seen = [], set()
        for row in reader:
            if set(row) != set(reader.fieldnames) or any(not v or not v.strip() for v in row.values()):
                raise ValueError('alvo incompleto')
            row = {k: v.strip() for k, v in row.items()}
            if not row['port'].isascii() or not row['port'].isdigit() or not 1 <= int(row['port']) <= 65535:
                raise ValueError('porta inválida')
            row['port'] = str(int(row['port']))
            if any(any(ord(c) < 32 for c in v) or v.startswith('-') for v in row.values()):
                raise ValueError('valor de alvo inválido')
            identity = (row['host'], row['port'], row['target_user'])
            if identity in seen:
                raise ValueError('alvo duplicado')
            seen.add(identity)
            targets.append(row)
    if not targets:
        raise ValueError('inventário vazio')
    return targets


def collect_offline(folder, index):
    """Fixtures numeradas na mesma ordem do inventário, começando em 1."""
    metadata = json.loads((folder / f'{index}.json').read_text(encoding='utf-8'))
    if not isinstance(metadata, dict) or set(metadata) - {'status', 'content'}:
        raise ValueError('metadados inválidos')
    status = metadata.get('status')
    if not isinstance(status, str):
        raise ValueError('estado de coleta deve ser texto')
    if status in ERRORS:
        return status, ''
    if status != 'ok' or not isinstance(metadata.get('content'), str):
        raise ValueError('resultado de coleta inválido')
    return status, metadata['content']



# Códigos privados do coletor remoto, distintos do 255 usado pelo cliente SSH.
REMOTE_ERRORS = {20: 'arquivo_ausente', 21: 'conta_inexistente',
                 22: 'sem_permissao', 23: 'falha_leitura', 24: 'falha_coleta'}
REMOTE_SCRIPT = r"""
account=$1
home=
[ -r /etc/passwd ] || exit 24
while IFS=: read -r name password uid gid gecos directory login_shell; do
    if [ "$name" = "$account" ]; then
        home=$directory
        break
    fi
done < /etc/passwd
[ -n "$home" ] || exit 21
case "$home" in /*) ;; *) exit 24 ;; esac
[ -d "$home" ] || exit 24
cd "$home" 2>/dev/null || exit 22
[ -x . ] || exit 22
if [ ! -e .ssh ] && [ ! -L .ssh ]; then exit 20; fi
[ -d .ssh ] || exit 24
cd .ssh 2>/dev/null || exit 22
[ -x . ] || exit 22
if [ ! -e authorized_keys ] && [ ! -L authorized_keys ]; then exit 20; fi
[ -f authorized_keys ] || exit 24
[ -r authorized_keys ] || exit 22
printf 'KEYAUDIT/1\n'
cat ./authorized_keys || exit 23
"""


def validate_remote_targets(targets):
    """Restringe entradas antes de qualquer conexão ou comando remoto."""
    for target in targets:
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:-]*', target['host']):
            raise ValueError('host inválido: use nome, alias SSH ou IP sem URI')
        for name in ('ssh_user', 'target_user'):
            if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]*[$]?', target[name]):
                raise ValueError(f'{name} inválido para coleta remota')


def collect_ssh(target, timeout, identity=None, env=None):
    """Lê somente o authorized_keys da conta local; nunca usa shell local."""
    command = [
        'ssh', '-T', '-a', '-x',
        '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
        '-o', f'ConnectTimeout={timeout}', '-o', 'ConnectionAttempts=1',
        '-o', 'ClearAllForwardings=yes', '-o', 'PermitLocalCommand=no',
        '-o', 'ControlMaster=no', '-o', 'ControlPath=none',
        '-o', 'RemoteCommand=none', '-o', 'ForkAfterAuthentication=no',
        '-o', 'StdinNull=no', '-o', 'SessionType=default', '-o', 'UpdateHostKeys=no',
    ]
    if identity is not None:
        command.extend(['-i', str(identity), '-o', 'IdentitiesOnly=yes'])
    if env is not None:
        command.extend(['-o', 'IdentityAgent=' + env['SSH_AUTH_SOCK']])
    command.extend(['-p', target['port'], '-l', target['ssh_user'], target['host'],
                    'sh -s -- ' + shlex.quote(target['target_user'])])
    try:
        # Grupo próprio permite encerrar também ProxyCommand/ProxyJump em timeout.
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, start_new_session=True, env=env) as process:
            try:
                stdout, _ = process.communicate(REMOTE_SCRIPT.encode('utf-8'), timeout=timeout)
            except (subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.communicate()
                if isinstance(exc, KeyboardInterrupt):
                    raise
                return 'timeout', ''
            if process.returncode != 0:
                return REMOTE_ERRORS.get(process.returncode, 'falha_ssh'), ''
        if not stdout.startswith(b'KEYAUDIT/1\n'):
            return 'falha_coleta', ''
        try:
            return 'ok', stdout[len(b'KEYAUDIT/1\n'):].decode('utf-8')
        except UnicodeError:
            return 'falha_leitura', ''
    except OSError:
        return 'falha_ssh', ''



@contextmanager
def unlocked_identity(identity):
    """Delega o segredo ao ssh-add e limita o agente à duração da auditoria."""
    try:
        terminal = open('/dev/tty', 'r+b', buffering=0)
    except OSError as exc:
        raise ValueError('--unlock-key requer terminal interativo; execute no Terminal ou carregue a chave previamente no ssh-agent e omita --unlock-key') from exc
    with terminal, tempfile.TemporaryDirectory(prefix='ka-') as folder:
        socket = str(Path(folder) / 'agent')
        env = dict(os.environ, SSH_AUTH_SOCK=socket, SSH_ASKPASS_REQUIRE='never')
        # Não reutilizar PID nem agente do operador. O socket explícito é passado
        # tanto ao ssh-add quanto ao SSH, mesmo se houver IdentityAgent no config.
        env.pop('SSH_AGENT_PID', None)
        with subprocess.Popen(['ssh-agent', '-D', '-a', socket],
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as agent:
            try:
                deadline = time.monotonic() + 3
                while not Path(socket).exists():
                    if agent.poll() is not None or time.monotonic() >= deadline:
                        raise ValueError('não foi possível iniciar o agente SSH temporário')
                    time.sleep(0.02)
                print('Desbloqueie a chave de conexão no terminal (OpenSSH).', file=sys.stderr)
                result = subprocess.run(['ssh-add', '-k', str(identity)],
                                        stdin=terminal, stdout=terminal, stderr=terminal,
                                        env=env, check=False)
                if result.returncode != 0:
                    raise ValueError('chave não desbloqueada ou operação cancelada; nenhuma coleta iniciada')
                yield env
            finally:
                if agent.poll() is None:
                    agent.terminate()
                try:
                    agent.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    agent.kill()
                    agent.wait()


def positive_timeout(value):
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError('timeout deve ser inteiro positivo') from exc
    if number < 1:
        raise argparse.ArgumentTypeError('timeout deve ser inteiro positivo')
    return number


def audit(targets, known, collector):
    rows = []
    summary = dict(alvos=len(targets), leituras_concluidas=0, reconhecidas=0,
                   desconhecidas=0, linhas_invalidas=0, formatos_nao_suportados=0,
                   resultados_coleta={})
    distinct = set()
    partial = False
    for index, target in enumerate(targets, 1):
        base = {k: target[k] for k in ('host', 'port', 'target_user')}
        base.update(path='~/.ssh/authorized_keys', line_number='', fingerprint='', detail='')
        try:
            status, content = collector(index)
        except (OSError, ValueError, UnicodeError):
            status, content = 'falha_fixture', ''
        if status == 'ok':
            summary['leituras_concluidas'] += 1
            if not content.strip():
                status = 'arquivo_vazio'
        else:
            partial = True
        counts = summary['resultados_coleta']
        counts[status] = counts.get(status, 0) + 1
        if status != 'ok':
            rows.append(dict(base, status=status))
            continue
        for number, line in enumerate(content.splitlines(), 1):
            try:
                value = fingerprint(line)
                if value is None:
                    continue
                distinct.add(value)
                classification = 'reconhecida' if value in known else 'desconhecida'
                summary['reconhecidas' if value in known else 'desconhecidas'] += 1
                rows.append(dict(base, line_number=number, fingerprint=value, status=classification))
            except ValueError as exc:
                unsupported = isinstance(exc, UnsupportedKey)
                summary['formatos_nao_suportados' if unsupported else 'linhas_invalidas'] += 1
                partial = True
                rows.append(dict(base, line_number=number,
                                 status='formato_nao_suportado' if unsupported else 'linha_invalida',
                                 detail=str(exc)))
    total = summary['reconhecidas'] + summary['desconhecidas']
    summary.update(fingerprints_distintos=len(distinct),
                   cobertura_coleta=100 * summary['leituras_concluidas'] / len(targets),
                   proporcao_reconhecida=100 * summary['reconhecidas'] / total if total else None,
                   resultado_parcial=partial)
    return rows, summary, 2 if partial else (1 if summary['desconhecidas'] else 0)



def write_report(path, rows, overwrite=False):
    """Publica CSV completo; falha de escrita não destrói a saída anterior."""
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', newline='',
                                         dir=path.parent, prefix='.keyaudit-',
                                         suffix='.tmp', delete=False) as output:
            temporary = Path(output.name)
            writer = csv.DictWriter(output, fieldnames=COLUMNS)
            writer.writeheader()
            writer.writerows(rows)
        if overwrite:
            os.replace(temporary, path)
        else:
            # Criar sem substituir um arquivo surgido após a validação inicial.
            os.link(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description='KeyAudit — auditoria de autorizações SSH estáticas')
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--offline', type=Path, metavar='PASTA')
    modes.add_argument('--remote', action='store_true', help='coletar via cliente OpenSSH')
    parser.add_argument('--timeout', type=positive_timeout, default=15,
                        help='limite total de segundos por alvo remoto (padrão: 15)')
    parser.add_argument('--inventory', type=Path, required=True)
    parser.add_argument('--known', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--overwrite', action='store_true')
    parser.add_argument('--identity', type=Path, metavar='CHAVE_PRIVADA',
                        help='chave local de conexão (distinta da lista --known)')
    parser.add_argument('--unlock-key', action='store_true',
                        help='desbloquear --identity via ssh-add em agente temporário')
    args = parser.parse_args(argv)
    try:
        targets = load_inventory(args.inventory)
        known = load_known(args.known)
        if args.output.resolve() in {args.inventory.resolve(), args.known.resolve()} or (
                args.offline and args.offline.resolve() in args.output.resolve().parents):
            raise ValueError('saída não pode substituir entradas ou fixtures')
        for source in (args.inventory, args.known):
            if args.output.exists() and args.output.samefile(source):
                raise ValueError('saída não pode substituir entradas')
        if args.output.exists() and not args.overwrite:
            raise ValueError('saída já existe; use --overwrite para substituir')
        if not args.output.parent.is_dir() or args.output.is_dir():
            raise ValueError('caminho de saída inválido')
        if args.offline and (args.identity is not None or args.unlock_key):
            raise ValueError('--identity e --unlock-key exigem --remote')
        if args.unlock_key and args.identity is None:
            raise ValueError('--unlock-key exige --identity')
        identity = args.identity.expanduser().resolve() if args.identity is not None else None
        if identity is not None:
            if not identity.is_file():
                raise ValueError('arquivo de chave de conexão inexistente ou inválido')
            if args.output.resolve() == identity or (args.output.exists() and args.output.samefile(identity)):
                raise ValueError('saída não pode substituir a chave de conexão')
        if args.remote:
            validate_remote_targets(targets)
        with ExitStack() as stack:
            env = stack.enter_context(unlocked_identity(identity)) if args.unlock_key else None
            if args.remote:
                collector = lambda index: collect_ssh(targets[index - 1], args.timeout, identity, env)
            else:
                collector = lambda index: collect_offline(args.offline, index)
            rows, summary, code = audit(targets, known, collector)
        write_report(args.output, rows, args.overwrite)
        print(json.dumps(summary, ensure_ascii=False, sort_keys=True, indent=2))
        return code
    except KeyboardInterrupt:
        print('Operação cancelada pelo usuário.', file=sys.stderr)
        return 2
    except (OSError, ValueError, UnicodeError) as exc:
        print(f'Erro: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
