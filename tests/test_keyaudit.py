import base64
import io
import json
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

import keyaudit as ka

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / 'fixtures/demo'
KEY = (DEMO / 'known_keys.pub').read_text().splitlines()[1]


class KeyAuditTests(unittest.TestCase):
    def test_fingerprint_reference(self):
        expected = json.loads((DEMO / 'expected_summary.json').read_text())
        self.assertEqual(ka.fingerprint(KEY), expected.pop('_known_fingerprint'))

    def test_comments_options_and_duplicates(self):
        fp = ka.fingerprint(KEY)
        self.assertEqual(fp, ka.fingerprint('command="echo hello world",no-pty ' + KEY + ' "'))
        self.assertIsNone(ka.fingerprint(' # comentário'))
        rows, summary, code = ka.audit(ka.load_inventory(DEMO / 'inventory.csv'),
            ka.load_known(DEMO / 'known_keys.pub'), lambda i: ka.collect_offline(DEMO, i))
        self.assertEqual((summary['reconhecidas'],summary['desconhecidas']), (3,1))
        self.assertEqual(summary['leituras_concluidas'],4)
        self.assertEqual(code,2)
        self.assertEqual(rows[-1]['status'],'reconhecida')
        expected=json.loads((DEMO / 'expected_summary.json').read_text())
        expected.pop('_known_fingerprint')
        self.assertEqual(summary, expected)

    def test_invalid_and_unsupported(self):
        for text in ['ssh-ed25519 !!!', 'command="unterminated ssh-ed25519 AAAA',
                     'ssh-ed25519 '+base64.b64encode(b'bad').decode()]:
            with self.subTest(text=text), self.assertRaises(ValueError):
                ka.fingerprint(text)
        with self.assertRaises(ka.UnsupportedKey):
            ka.fingerprint('ssh-rsa AAAA comment')
        blob=base64.b64decode(KEY.split()[1])+b'extra'
        with self.assertRaises(ValueError):
            ka.fingerprint('ssh-ed25519 '+base64.b64encode(blob).decode())

    def test_coverage_and_exit_codes(self):
        targets=ka.load_inventory(DEMO/'inventory.csv')[:4]
        rows, s, code=ka.audit(targets,set(),lambda i: ('ok','') if i<=2 else ('timeout',''))
        self.assertEqual(s['cobertura_coleta'],50)
        self.assertIsNone(s['proporcao_reconhecida'])
        self.assertEqual(code,2)
        for known, expected in [(set(),1),({ka.fingerprint(KEY)},0)]:
            self.assertEqual(ka.audit(targets[:1],known,lambda i: ('ok',KEY))[2],expected)

    def test_cli_reproducible_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            output=Path(tmp)/'report.csv'
            args=['--offline',str(DEMO),'--inventory',str(DEMO/'inventory.csv'),
                  '--known',str(DEMO/'known_keys.pub'),'--output',str(output)]
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(ka.main(args),2)
                original=output.read_bytes()
                self.assertEqual(ka.main(args),2)
                self.assertEqual(output.read_bytes(),original)
                self.assertEqual(ka.main(args+['--overwrite']),2)
                self.assertEqual(output.read_bytes(),original)
            self.assertEqual(original,(DEMO/'expected_report.csv').read_bytes())

    def test_inventory_and_known_fail_before_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'input.csv'
            for body in ['host,port,ssh_user,target_user\n',
                         'host,port,ssh_user,target_user\nx,22,a,b\nx,22,c,b\n',
                         'host,port,ssh_user,target_user\nx,99999,a,b\n']:
                path.write_text(body)
                with self.assertRaises(ValueError): ka.load_inventory(path)
            path.write_text('ssh-ed25519 broken\n')
            with self.assertRaises(ValueError): ka.load_known(path)

    def test_broken_fixture_continues(self):
        def collector(i):
            if i==1: raise ValueError('fixture inválida')
            return 'ok',KEY
        rows,s,code=ka.audit(ka.load_inventory(DEMO/'inventory.csv')[:2],set(),collector)
        self.assertEqual([r['status'] for r in rows],['falha_fixture','desconhecida'])
        self.assertEqual(code,2)


if __name__=='__main__': unittest.main()
