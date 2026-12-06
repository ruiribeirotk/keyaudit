"""KeyAudit: primeira etapa offline, sem dependências externas."""
import argparse
import base64
import binascii
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys

COLUMNS = ['host', 'port', 'target_user', 'path', 'line_number',
           'fingerprint', 'status', 'detail']
ERRORS = {'arquivo_ausente', 'conta_inexistente', 'sem_permissao',
          'falha_ssh', 'timeout'}


class UnsupportedKey(ValueError):
    """Formato fora da primeira etapa."""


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
        raise UnsupportedKey('primeira etapa aceita somente ssh-ed25519')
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
    if status in ERRORS:
        return status, ''
    if status != 'ok' or not isinstance(metadata.get('content'), str):
        raise ValueError('resultado de coleta inválido')
    return status, metadata['content']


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


def main(argv=None):
    parser = argparse.ArgumentParser(description='KeyAudit — auditoria offline de fixtures fictícias')
    parser.add_argument('--offline', type=Path, required=True, metavar='PASTA')
    parser.add_argument('--inventory', type=Path, required=True)
    parser.add_argument('--known', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--overwrite', action='store_true')
    args = parser.parse_args(argv)
    try:
        targets = load_inventory(args.inventory)
        known = load_known(args.known)
        if args.output.resolve() in {args.inventory.resolve(), args.known.resolve()} or args.offline.resolve() in args.output.resolve().parents:
            raise ValueError('saída não pode substituir entradas ou fixtures')
        rows, summary, code = audit(targets, known, lambda index: collect_offline(args.offline, index))
        with args.output.open('w' if args.overwrite else 'x', encoding='utf-8', newline='') as output:
            writer = csv.DictWriter(output, fieldnames=COLUMNS)
            writer.writeheader()
            writer.writerows(rows)
        print(json.dumps(summary, ensure_ascii=False, sort_keys=True, indent=2))
        return code
    except (OSError, ValueError, UnicodeError) as exc:
        print(f'Erro: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
