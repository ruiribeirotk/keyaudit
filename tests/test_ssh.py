"""Testes do contrato SSH e do script remoto, sem rede nem servidores."""
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

import keyaudit as ka

DEMO = Path(__file__).resolve().parents[1] / 'fixtures/demo'
KEY = (DEMO / 'known_keys.pub').read_text().splitlines()[1]
TARGET = dict(host='server.example', port='22', ssh_user='auditor', target_user='aluno')


class SSHTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        # Cliente executável simulado: recebe os mesmos argumentos e stdin do SSH.
        fake = self.root / 'ssh'
        fake.write_text('#!' + sys.executable + '\n' + '''import json, os, sys, time
from pathlib import Path
Path(os.environ['SSH_TEST_LOG']).write_text(json.dumps({'args':sys.argv[1:],'input':sys.stdin.read()}))
if os.environ.get('SSH_TEST_SLEEP'):
    time.sleep(5)
sys.stdout.buffer.write(b'KEYAUDIT/1' + bytes([10]) + os.environ.get('SSH_TEST_CONTENT','').encode())
sys.exit(int(os.environ.get('SSH_TEST_EXIT','0')))
''')
        fake.chmod(0o700)
        self.log = self.root / 'log.json'
        self.env = patch.dict(os.environ, {
            'PATH': str(self.root) + os.pathsep + os.environ.get('PATH', ''),
            'SSH_TEST_LOG': str(self.log), 'SSH_TEST_CONTENT': KEY,
            'SSH_TEST_EXIT': '0', 'SSH_TEST_SLEEP': '',
        })
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_success_and_safe_command(self):
        self.assertEqual(ka.collect_ssh(TARGET, 3), ('ok', KEY))
        log = json.loads(self.log.read_text())
        args = log['args']
        for option in ['BatchMode=yes', 'StrictHostKeyChecking=yes',
                       'ConnectTimeout=3', 'ClearAllForwardings=yes',
                       'PermitLocalCommand=no', 'ControlPath=none']:
            self.assertIn(option, args)
        self.assertEqual(args[-2:], ['server.example', 'sh -s -- aluno'])
        self.assertEqual(log['input'], ka.REMOTE_SCRIPT)
        self.assertNotIn('sudo', log['input'])

    def test_error_mapping_discards_partial_output(self):
        for code, status in {**ka.REMOTE_ERRORS, 255: 'falha_ssh', 1: 'falha_ssh'}.items():
            with self.subTest(code=code), patch.dict(os.environ, {'SSH_TEST_EXIT':str(code)}):
                self.assertEqual(ka.collect_ssh(TARGET, 3), (status, ''))

    def test_total_timeout(self):
        with patch.dict(os.environ, {'SSH_TEST_SLEEP':'yes'}):
            self.assertEqual(ka.collect_ssh(TARGET, 1), ('timeout', ''))

    def test_missing_client(self):
        with patch('keyaudit.subprocess.Popen', side_effect=FileNotFoundError):
            self.assertEqual(ka.collect_ssh(TARGET, 1), ('falha_ssh', ''))

    def test_invalid_utf8(self):
        # Contrato de decodificação: não produzir fingerprint de conteúdo corrompido.
        with patch('keyaudit.subprocess.Popen') as factory:
            process = factory.return_value.__enter__.return_value
            process.communicate.return_value = (b'KEYAUDIT/1\n\xff', None)
            process.returncode = 0
            self.assertEqual(ka.collect_ssh(TARGET, 1), ('falha_leitura', ''))

    def test_missing_protocol_is_not_empty_file(self):
        with patch('keyaudit.subprocess.Popen') as factory:
            process = factory.return_value.__enter__.return_value
            process.communicate.return_value = (b'', None)
            process.returncode = 0
            self.assertEqual(ka.collect_ssh(TARGET, 1), ('falha_coleta', ''))

    def test_inventory_rejects_command_injection(self):
        for field in ('host', 'ssh_user', 'target_user'):
            for value in ('-oProxyCommand=touch /tmp/x', 'name; echo x', '$(id)', 'a b', 'a\nroot'):
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    ka.validate_remote_targets([dict(TARGET, **{field:value})])
        ka.validate_remote_targets([dict(TARGET,host='2001:db8::1')])
        ka.validate_remote_targets([dict(TARGET,target_user='machine$')])

    def test_remote_cli_and_preflight(self):
        inv = self.root / 'inventory.csv'
        inv.write_text('host,port,ssh_user,target_user\nserver.example,22,auditor,aluno\n')
        output = self.root / 'report.csv'
        args = ['--remote', '--inventory', str(inv), '--known', str(DEMO / 'known_keys.pub'),
                '--output',str(output),'--timeout','3']
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(ka.main(args),0)
            self.log.unlink()
            self.assertEqual(ka.main(args),2)
            self.assertFalse(self.log.exists(), 'não conectar se a saída já existe')
            with patch.dict(os.environ, {'SSH_TEST_EXIT':'255'}):
                self.assertEqual(ka.main(args+['--overwrite']),2)
                self.assertIn('falha_ssh',output.read_text())
        for modes in ([], ['--remote','--offline',str(DEMO)], ['--remote','--timeout','0']):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                ka.main(modes)

    def test_failure_followed_by_success(self):
        targets = [TARGET, TARGET]
        def collector(index):
            with patch.dict(os.environ, {'SSH_TEST_EXIT':'255' if index == 1 else '0'}):
                return ka.collect_ssh(TARGET, 3)
        rows, summary, code = ka.audit(targets, {ka.fingerprint(KEY)}, collector)
        self.assertEqual([r['status'] for r in rows], ['falha_ssh','reconhecida'])
        self.assertEqual(summary['cobertura_coleta'],50)
        self.assertEqual(code,2)


class RemoteScriptTests(unittest.TestCase):
    def test_local_account_lookup_and_file_states(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Nome com espaço comprova que o diretório vem do cadastro e é citado.
            home = root / 'home ficticio'
            home.mkdir()
            passwd = root / 'passwd'
            passwd.write_text(f'aluno:x:1000:1000:Ficticio:{home}:/bin/sh\n')
            script = ka.REMOTE_SCRIPT.replace('/etc/passwd', shlex.quote(str(passwd)))
            def run(account='aluno'):
                return subprocess.run(['sh','-s','--',account], input=script,
                                      text=True,capture_output=True,timeout=3)
            self.assertEqual(run('desconhecido').returncode,21)
            self.assertEqual(run().returncode,20)
            ssh = home / '.ssh'
            ssh.mkdir()
            self.assertEqual(run().returncode,20)
            authorized = ssh / 'authorized_keys'
            authorized.write_text('')
            result = run()
            self.assertEqual((result.returncode,result.stdout),(0,'KEYAUDIT/1\n'))
            authorized.write_text(KEY+'\n')
            result = run()
            self.assertEqual((result.returncode,result.stdout),(0,'KEYAUDIT/1\n'+KEY+'\n'))
            if os.geteuid() != 0:
                authorized.chmod(0o000)
                try:
                    self.assertEqual(run().returncode,22)
                finally:
                    authorized.chmod(0o600)
                ssh.chmod(0o000)
                try:
                    self.assertEqual(run().returncode,22)
                finally:
                    ssh.chmod(0o700)
            authorized.unlink()
            authorized.mkdir()
            self.assertEqual(run().returncode,24)


if __name__ == '__main__':
    unittest.main()
