"""Regressões encontradas durante a revisão crítica do artefato."""
import json
from pathlib import Path
import signal
import tempfile
import unittest
from unittest.mock import patch

import keyaudit as ka


class ReviewRegressions(unittest.TestCase):
    def test_malformed_fixture_does_not_abort_later_targets(self):
        target = dict(host='ficticio.example', port='22', ssh_user='a', target_user='a')
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder/'2.json').write_text(json.dumps({'status':'ok','content':''}))
            for status in ([], {}, None, 3, False):
                with self.subTest(status=status):
                    (folder/'1.json').write_text(json.dumps({'status':status}))
                    rows, summary, code = ka.audit([target,target],set(),
                                                  lambda i:ka.collect_offline(folder,i))
                    self.assertEqual([r['status'] for r in rows],['falha_fixture','arquivo_vazio'])
                    self.assertEqual(summary['cobertura_coleta'],50)
                    self.assertEqual(code,2)

    def test_interrupt_terminates_ssh_group(self):
        target = dict(host='ficticio.example', port='22', ssh_user='a', target_user='a')
        with patch('keyaudit.subprocess.Popen') as factory, patch('keyaudit.os.killpg') as kill:
            process = factory.return_value.__enter__.return_value
            process.pid = 12345
            process.communicate.side_effect = [KeyboardInterrupt, (b'',None)]
            with self.assertRaises(KeyboardInterrupt):
                ka.collect_ssh(target,1)
            kill.assert_called_once_with(12345,signal.SIGKILL)
            self.assertEqual(process.communicate.call_count,2)

    def test_failed_write_preserves_previous_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'report.csv'
            path.write_text('relatório anterior')
            with patch('keyaudit.csv.DictWriter.writerows',side_effect=OSError('disco cheio')):
                with self.assertRaises(OSError):
                    ka.write_report(path,[],overwrite=True)
                self.assertEqual(path.read_text(),'relatório anterior')
                path.unlink()
                with self.assertRaises(OSError):
                    ka.write_report(path,[])
                self.assertFalse(path.exists())
            self.assertEqual(list(Path(tmp).iterdir()),[])

    def test_no_overwrite_even_if_report_appears_during_collection(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'report.csv'
            path.write_text('criado por outra execução')
            with self.assertRaises(FileExistsError):
                ka.write_report(path,[])
            self.assertEqual(path.read_text(),'criado por outra execução')
            self.assertEqual(list(Path(tmp).iterdir()),[path])


if __name__ == '__main__':
    unittest.main()
