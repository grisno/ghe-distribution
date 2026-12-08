"""Compile ordinary Java fixtures and compare public metadata without executing code."""
import io
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from qualification.comparison import java_api, analyze


@unittest.skipUnless(shutil.which('javac'), 'JDK required')
class JavaApiTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.root=Path(temp.name)

    def compile(self, source, role):
        root=self.root/role;root.mkdir();(root/'Demo.java').write_text(source)
        subprocess.run(['javac','-d',str(root),str(root/'Demo.java')],check=True,capture_output=True,timeout=30)
        return (root/'Demo.class').read_bytes()

    def war(self, name, data):
        nested=io.BytesIO()
        with zipfile.ZipFile(nested,'w') as archive:archive.writestr('Demo.class',data)
        path=self.root/name
        with zipfile.ZipFile(path,'w') as archive:archive.writestr('WEB-INF/lib/demo.jar',nested.getvalue())
        return path

    def test_body_change_compatible_but_signature_change_detected(self):
        source='public class Demo { public static final int C=7; public int value(int x) { return x; } private int hidden(){return 1;} }'
        a=self.compile(source,'a'); b=self.compile(source.replace('return x;', 'return x+1;').replace('return 1;', 'return 2;'),'b')
        c=self.compile(source.replace('int value(int x)', 'long value(long x)'),'c')
        self.assertEqual(java_api.class_api(a),java_api.class_api(b))
        old=java_api.archive_api(self.war('a.war',a));new=java_api.archive_api(self.war('c.war',c))
        lost,added=java_api.regressions(old,new)
        self.assertTrue(lost);self.assertTrue(added)
        self.assertIn('WEB-INF/lib/demo.jar!/Demo.class',old)
        def manifest(api):return {'elf':{},'archives':{'test.war':{'entries':['WEB-INF/lib/demo.jar'],'classes':[],'api':api}},'headers':{},'stage':{}}
        self.assertTrue(analyze.compare(manifest(old),manifest(new))['java_structure_changes'])

    def test_constant_and_exception_change(self):
        a='public class Demo { public static final int C=7; protected void run() throws java.io.IOException {} }'
        b=a.replace('C=7','C=9').replace('java.io.IOException','java.lang.Exception')
        old={'Demo':java_api.class_api(self.compile(a,'a'))};new={'Demo':java_api.class_api(self.compile(b,'b'))}
        lost,_=java_api.regressions(old,new)
        self.assertEqual({x.get('kind') for x in lost},{'fields','methods'})

    def test_truncation_and_invalid_input(self):
        data=self.compile('public class Demo {}','a')
        for n in range(len(data)):
            with self.subTest(n=n),self.assertRaises(ValueError):java_api.class_api(data[:n])
        with self.assertRaises(ValueError):java_api.class_api(data+b'\x00')
        with self.assertRaises(ValueError):java_api.class_api(b'not a class')


class ArchiveLimitTests(unittest.TestCase):
    def test_nested_budget_and_unsafe_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'bad.war'
            nested=io.BytesIO()
            with zipfile.ZipFile(nested,'w') as z:z.writestr('../outside.class',b'no')
            with zipfile.ZipFile(path,'w') as z:z.writestr('WEB-INF/lib/bad.jar',nested.getvalue())
            with self.assertRaises(ValueError):java_api.archive_api(path)
            with zipfile.ZipFile(path,'w') as z:z.writestr('Broken.class',b'not a class')
            with self.assertRaises(ValueError):java_api.archive_api(path)

    def test_two_nested_jar_levels_allowed_third_rejected(self):
        def jar(name, data=b'payload'):
            out=io.BytesIO()
            with zipfile.ZipFile(out,'w') as z:z.writestr(name,data)
            return out.getvalue()
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'nested.jar'
            level2=jar('note.txt')
            level1=jar('level2.jar',level2)
            with zipfile.ZipFile(path,'w') as z:z.writestr('level1.jar',level1)
            self.assertEqual(java_api.archive_api(path),{})
            level3=jar('level3.jar',level2)
            level2_bad=jar('level2.jar',level3)
            level1_bad=jar('level1.jar',level2_bad)
            with zipfile.ZipFile(path,'w') as z:z.writestr('level0.jar',level1_bad)
            with self.assertRaisesRegex(ValueError,'Unsupported nested Java archive'):
                java_api.archive_api(path)
            # A caller may deliberately scope nested API inspection while the
            # enclosing archive remains structurally inventoried elsewhere.
            self.assertEqual(java_api.archive_api(path, lambda name: False), {})


if __name__=='__main__':unittest.main()
