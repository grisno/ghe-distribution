"""Exercise actual error propagation through JSON parsing and filesystem traversal."""
import errno
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from evidence import collector, integrity
import test_transport


class ErrorPropagationTests(unittest.TestCase):
    def test_strict_json_nonfinite_constants(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'data.json'
            for constant in ('NaN', 'Infinity', '-Infinity'):
                for document in (constant, '{"nested": [' + constant + ']}'):
                    with self.subTest(document=document):
                        path.write_text(document, encoding='utf-8')
                        with self.assertRaises(ValueError) as caught:
                            integrity.load(path)
                        self.assertEqual(str(caught.exception), constant)
            path.write_text('{"nested": [null, 0, "NaN", 1.25]}', encoding='utf-8')
            self.assertEqual(integrity.load(path), {'nested': [None, 0, 'NaN', 1.25]})

    def test_inventory_walk_error_propagates_before_hashing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            blocked = root / 'blocked'
            blocked.mkdir()
            (root / 'regular').write_bytes(b'evidence')
            error = PermissionError(errno.EACCES, 'fixture traversal denied', str(blocked))
            scan = os.scandir

            def deny(path):
                if Path(path) == blocked:
                    raise error
                return scan(path)

            with patch.object(os, 'scandir', side_effect=deny), \
                 patch.object(integrity, 'fingerprint') as fingerprint:
                with self.assertRaises(PermissionError) as caught:
                    integrity.inventory(root, ())
                self.assertIs(caught.exception, error)
                fingerprint.assert_not_called()

    def test_collector_walk_error_propagates_before_copying(self):
        fixture = test_transport.TransportTests('test_producer_separate_verifier')
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        blocked = fixture.root / 'stage-client'
        destination = fixture.parent / 'not-created'
        error = PermissionError(errno.EACCES, 'fixture traversal denied', str(blocked))
        scan = os.scandir

        def deny(path):
            if Path(path) == blocked:
                raise error
            return scan(path)

        with patch.object(os, 'scandir', side_effect=deny), \
             patch.object(collector.shutil, 'copytree') as copytree, \
             patch.object(collector.shutil, 'copy2') as copy2:
            with self.assertRaises(PermissionError) as caught:
                collector.collect(fixture.root, destination, fixture.context, {})
            self.assertIs(caught.exception, error)
            copytree.assert_not_called()
            copy2.assert_not_called()
        self.assertFalse(destination.exists())


if __name__ == '__main__':
    unittest.main()
