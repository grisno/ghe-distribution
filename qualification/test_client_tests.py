import tempfile
import unittest
from pathlib import Path
from qualification.comparison import client_tests


class ClientTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)
        self.path=self.root/'demo/target/surefire-reports/TEST-Demo.xml';self.path.parent.mkdir(parents=True)
        self.log=self.root/'build.log'
        self.report='<testsuite tests="1" failures="0" errors="0" skipped="0"><testcase classname="Demo" name="test"/></testsuite>'
        self.path.write_text(self.report);self.log.write_text('[INFO] --- frontend:1.12.1:karma (run-tests) @ guacamole-common-js ---\nFirefox: Executed 10 of 10 SUCCESS\nTOTAL: 10 SUCCESS\n[INFO] BUILD SUCCESS\n')

    def test_inventory_and_comparison(self):
        b=client_tests.inspect(self.root,self.log);self.assertEqual(b['java_cases'],1);self.assertEqual(b['browser_cases'],10)
        self.assertTrue(client_tests.equivalent(b,b,'self-check'))
        self.assertTrue(client_tests.equivalent(b,b,'feature'))
        self.assertTrue(client_tests.equivalent(b,b,'patch'))
        self.path.write_text(self.report.replace('name="test"','name="renamed"'));c=client_tests.inspect(self.root,self.log)
        self.assertFalse(client_tests.equivalent(b,c,'self-check'));self.assertFalse(client_tests.equivalent(b,c,'feature'))
        low={**b,'browser_cases':b['browser_cases']-1}
        self.assertFalse(client_tests.equivalent(b,low,'feature'))
        self.assertFalse(client_tests.equivalent(b,c,'patch'));self.assertFalse(client_tests.equivalent(b,low,'patch'))

    def test_missing_browser_evidence(self):
        for log in ('[INFO] BUILD SUCCESS\n','TOTAL: 10 SUCCESS\nTOTAL: 11 SUCCESS\n[INFO] BUILD SUCCESS\n','TOTAL: 10 SUCCESS\n[INFO] BUILD FAILURE\n'):
            self.log.write_text(log)
            with self.subTest(log=log),self.assertRaises(ValueError):client_tests.inspect(self.root,self.log)

    def test_invalid_junit(self):
        for data in (self.report.replace('tests="1"','tests="2"'),self.report.replace('skipped="0"','skipped="1"'),self.report.replace('/>','><failure/></testcase>'), '<!DOCTYPE testsuite>'+self.report,'broken'):
            self.path.write_text(data)
            with self.subTest(data=data),self.assertRaises(ValueError):client_tests.inspect(self.root,self.log)

    def test_irrelevant_reports_ignored(self):
        extra=self.root/'node_modules/test/target/surefire-reports/TEST-Demo.xml';extra.parent.mkdir(parents=True);extra.write_text('broken')
        (self.path.parent/'notes.txt').write_text('not a test')
        self.assertEqual(len(client_tests.paths(self.root)),1)

    def test_linked_report_directory_rejected(self):
        original=self.path.parent;other=self.root/'external-reports';original.rename(other);original.symlink_to(other,target_is_directory=True)
        with self.assertRaisesRegex(ValueError,'Linked JUnit report directory'):client_tests.paths(self.root)

    def test_missing_and_linked_report(self):
        self.path.unlink()
        with self.assertRaises(ValueError):client_tests.inspect(self.root,self.log)
        original=self.root/'outside.xml';original.write_text(self.report);self.path.symlink_to(original)
        with self.assertRaises(ValueError):client_tests.inspect(self.root,self.log)


if __name__=='__main__':unittest.main()
