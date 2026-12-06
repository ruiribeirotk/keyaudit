"""Desbloqueio por OpenSSH: segredo nunca é lido pelo código do KeyAudit."""
import io
import json
import os
from pathlib import Path
import pty
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import MagicMock, patch

import keyaudit as ka

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / 'fixtures/demo'


class AuthTests(unittest.TestCase):
    def test_agent_is_scoped_and_cleaned_on_error(self):
        agent = MagicMock()
        agent.poll.return_value = None
        agent.pid = 123
        with tempfile.TemporaryDirectory() as tmp, open(os.devnull, 'r+b') as tty:
            with patch('keyaudit.open', return_value=tty), patch('keyaudit.subprocess.Popen') as factory, \
                    patch('keyaudit.subprocess.run') as run, patch('keyaudit.Path.exists', return_value=True):
                factory.return_value.__enter__.return_value = agent
                run.return_value.returncode = 0
                previous = os.environ.get('SSH_AUTH_SOCK')
                with self.assertRaisesRegex(RuntimeError, 'falha simulada'):
                    with ka.unlocked_identity(Path(tmp) / 'identity') as env:
                        self.assertNotEqual(env['SSH_AUTH_SOCK'], previous)
                        self.assertEqual(env['SSH_ASKPASS_REQUIRE'], 'never')
                        self.assertNotIn('SSH_AGENT_PID', env)
                        self.assertEqual(os.environ.get('SSH_AUTH_SOCK'), previous)
                        raise RuntimeError('falha simulada')
                agent.terminate.assert_called_once()
                agent.wait.assert_called_once_with(timeout=3)
                args, kwargs = run.call_args
                self.assertEqual(args[0][:2], ['ssh-add', '-k'])
                self.assertIs(kwargs['stdin'], tty)

    def test_no_terminal_has_actionable_error(self):
        with patch('keyaudit.open', side_effect=OSError), self.assertRaisesRegex(ValueError, 'terminal interativo'):
            with ka.unlocked_identity(Path('identity')):
                self.fail('não deve desbloquear')

    def test_unlock_failure_prevents_collection_and_cleans_agent(self):
        agent = MagicMock()
        agent.poll.return_value = None
        with open(os.devnull, 'r+b') as tty, patch('keyaudit.open', return_value=tty), \
                patch('keyaudit.subprocess.Popen') as factory, patch('keyaudit.subprocess.run') as run, \
                patch('keyaudit.Path.exists', return_value=True):
            factory.return_value.__enter__.return_value = agent
            run.return_value.returncode = 1
            with self.assertRaisesRegex(ValueError, 'nenhuma coleta'):
                with ka.unlocked_identity(Path('identity')):
                    self.fail('não deve coletar após erro de desbloqueio')
            agent.terminate.assert_called_once()

    def test_explicit_identity_and_agent_reach_ssh(self):
        from test_ssh import TARGET
        with patch('keyaudit.subprocess.Popen') as factory:
            process = factory.return_value.__enter__.return_value
            process.returncode = 0
            process.communicate.return_value = (b'KEYAUDIT/1\n', None)
            env = dict(os.environ, SSH_AUTH_SOCK='/tmp/test-agent')
            self.assertEqual(ka.collect_ssh(TARGET, 3, Path('/tmp/test key'), env), ('ok', ''))
            args, kwargs = factory.call_args
            command = args[0]
            self.assertEqual(command[command.index('-i') + 1], '/tmp/test key')
            self.assertIn('IdentityAgent=/tmp/test-agent', command)
            self.assertIn('IdentitiesOnly=yes', command)
            self.assertIn('BatchMode=yes', command)
            self.assertEqual(kwargs['env'], env)

    def test_invalid_combinations_and_identity_protection(self):
        with tempfile.TemporaryDirectory() as tmp:
            identity = Path(tmp) / 'identity'
            identity.write_text('dummy private key, not real')
            common = ['--inventory', str(DEMO/'inventory.csv'), '--known',str(DEMO/'known_keys.pub'),
                      '--output',str(Path(tmp)/'report.csv')]
            cases = [['--remote','--unlock-key'], ['--offline',str(DEMO),'--identity',str(identity)],
                     ['--remote','--identity',str(Path(tmp)/'missing')]]
            with patch('keyaudit.collect_ssh') as collect, redirect_stderr(io.StringIO()):
                for options in cases:
                    self.assertEqual(ka.main(common+options),2)
                self.assertEqual(ka.main(common+['--remote','--identity',str(identity),
                                                '--output',str(identity),'--overwrite']),2)
                collect.assert_not_called()
            self.assertEqual(identity.read_text(), 'dummy private key, not real')

    @unittest.skipUnless(shutil.which('ssh-keygen') and shutil.which('ssh-add') and shutil.which('ssh-agent'),
                         'integração local requer ferramentas OpenSSH')
    def test_real_encrypted_key_prompt_without_echo_or_persistence(self):
        # Chave e passphrase descartáveis de teste. Nenhuma conexão remota.
        phrase = 'keyaudit-test-only-123'
        with tempfile.TemporaryDirectory() as tmp:
            identity = Path(tmp) / 'encrypted'
            subprocess.run(['ssh-keygen','-q','-t','ed25519','-N',phrase,'-f',str(identity)],
                           check=True, capture_output=True)
            script = '''import json, os, subprocess
from pathlib import Path
from keyaudit import unlocked_identity
with unlocked_identity(Path(os.environ['KEYAUDIT_TEST_IDENTITY'])) as env:
    sock=env['SSH_AUTH_SOCK']
    result=subprocess.run(['ssh-add','-l'],env=env,capture_output=True,text=True,check=True)
    assert 'ED25519' in result.stdout
assert not Path(sock).exists()
print('AUTH_OK_NO_SOCKET',flush=True)
'''
            pid, fd = pty.fork()
            if pid == 0:
                os.environ['KEYAUDIT_TEST_IDENTITY'] = str(identity)
                os.chdir(ROOT)
                os.execv(sys.executable, [sys.executable, '-c', script])
            output = b''
            sent = False
            deadline = time.monotonic() + 15
            try:
                while time.monotonic() < deadline:
                    ready, _, _ = select.select([fd], [], [], 0.2)
                    if not ready:
                        continue
                    try:
                        data = os.read(fd, 4096)
                    except OSError:
                        break
                    if not data:
                        break
                    output += data
                    if b'passphrase' in output.lower() and not sent:
                        os.write(fd, phrase.encode() + b'\n')
                        sent = True
                    if b'AUTH_OK_NO_SOCKET' in output:
                        break
                self.assertTrue(sent, output.decode(errors='replace'))
                self.assertIn(b'AUTH_OK_NO_SOCKET', output)
                self.assertNotIn(phrase.encode(), output)
            finally:
                os.close(fd)
                if os.waitpid(pid, os.WNOHANG)[0] == 0:
                    os.kill(pid, signal.SIGTERM)
                    os.waitpid(pid, 0)


if __name__ == '__main__':
    unittest.main()
