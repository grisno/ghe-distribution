"""Real Ed25519 verification, synthetic lab observations; no production claim."""
import copy
import datetime as dt
import hashlib
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from qualification.comparison import lab_evidence as lab
from qualification.comparison.pair import digest


def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def write(path,data):path.write_text(json.dumps(data,sort_keys=True,allow_nan=False))


class PerformanceTests(unittest.TestCase):
    def test_alternation_and_budget(self):
        b={name:100 for name in lab.METRICS};c=b.copy();c['latency_p95_ms']=111
        samples=[{'order':['baseline','candidate'] if i%2==0 else ['candidate','baseline'],'baseline':b,'candidate':c} for i in range(5)]
        budgets={n:.1 for n in b};self.assertFalse(lab.performance(samples,budgets)['latency_p95_ms']['pass'])
        self.assertTrue(lab.performance(samples,budgets)['peak_rss_mib']['pass'])
        with self.assertRaises(ValueError):lab.performance(samples[:4],budgets)
        broken=copy.deepcopy(samples);broken[0]['order'].reverse()
        with self.assertRaises(ValueError):lab.performance(broken,budgets)
        broken=copy.deepcopy(samples);broken[0]['candidate']['cpu_seconds']=True
        with self.assertRaises(ValueError):lab.performance(broken,budgets)


@unittest.skipUnless(shutil.which('openssl'), 'OpenSSL required')
class LabEvidenceTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.root=Path(temp.name)
        (self.root/'logs').mkdir();self.keys={};pins={}
        for name in ('lab','reviewer'):
            priv=self.root/(name+'.private');pub=self.root/(name+'.public')
            subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',str(priv)],check=True,capture_output=True,timeout=10)
            der=subprocess.run(['openssl','pkey','-in',str(priv),'-pubout','-outform','DER'],check=True,capture_output=True,timeout=10).stdout
            subprocess.run(['openssl','pkey','-in',str(priv),'-pubout','-out',str(pub)],check=True,capture_output=True,timeout=10)
            self.keys[name]=(priv,pub);pins[name]=hashlib.sha256(der).hexdigest()
        self.policy={'schema':1,'keys':pins,'max_age_hours':24,'performance':{m:.1 for m in lab.METRICS}}
        self.pair=self.root/'pair.json';self.artifact=self.root/'artifact.bin';self.artifact.write_bytes(b'local synthetic candidate')
        context={'distribution_commit':'a'*40}
        write(self.pair,{'status':'PASS','release_status':'NOT_QUALIFIED','pair_id':'b'*64,'contexts':{'baseline':context,'candidate':context}})
        write(self.root/'environment.json',{'schema':1,'target':{'os':'debian','os_version':'13','architecture':'amd64'},'host_id':'c'*64,'workload_id':'d'*64})
        self.subject={'repository':'grisno/ghe-distribution','distribution_commit':'a'*40,'pair_id':'b'*64,'pair_report_sha256':sha(self.pair),'candidate_artifact_sha256':sha(self.artifact),'policy_sha256':digest(self.policy),'lab_environment_sha256':sha(self.root/'environment.json')}
        self.now=dt.datetime(2026,12,8,12,tzinfo=dt.timezone.utc)
        rows={}
        for check in lab.REQUIRED:
            path=self.root/'logs'/(check+'.log');path.write_text('Synthetic test observation: '+check+'\n')
            rows[check]={'status':'PASS','logs':[{'path':'logs/'+path.name,'sha256':sha(path)}]}
        vec={m:100 for m in lab.METRICS}
        self.report={'schema':1,'subject':self.subject.copy(),'created_utc':'2026-12-08T10:00:00Z','checks':rows,'performance':[{'order':['baseline','candidate'] if i%2==0 else ['candidate','baseline'],'baseline':vec.copy(),'candidate':vec.copy()} for i in range(5)]}
        self.approval={'schema':1,'subject':self.subject.copy(),'created_utc':'2026-12-08T11:00:00Z','decision':'APPROVE_EVIDENCE'}

    def sign(self,name):
        subprocess.run(['openssl','pkeyutl','-sign','-inkey',str(self.keys[name][0]),'-rawin','-in',str(self.root/(name+'.json')),'-out',str(self.root/(name+'.sig'))],check=True,capture_output=True,timeout=10)

    def prepare(self):
        write(self.root/'lab.json',self.report);self.sign('lab');self.approval['lab_sha256']=sha(self.root/'lab.json')
        write(self.root/'review.json',self.approval)
        subprocess.run(['openssl','pkeyutl','-sign','-inkey',str(self.keys['reviewer'][0]),'-rawin','-in',str(self.root/'review.json'),'-out',str(self.root/'review.sig')],check=True,capture_output=True,timeout=10)

    def assess(self):return lab.assess(self.root,self.policy,self.subject,self.pair,self.artifact,self.keys['lab'][1],self.keys['reviewer'][1],now=self.now)

    def test_signed_report_never_authorizes_publication(self):
        self.prepare();result=self.assess();self.assertEqual(result['status'],'EVIDENCE_ACCEPTED');self.assertEqual(len(result['controls']),14);self.assertFalse(result['publication_authorized'])

    def test_missing_and_failed_checks(self):
        self.report['checks']['rdp']['status']='NOT_RUN';self.prepare();self.assertEqual(self.assess()['blocking_controls'],['QUAL-010'])
        del self.report['checks']['rdp'];self.prepare()
        with self.assertRaises(ValueError):self.assess()

    def test_tamper_artifact_and_log(self):
        self.prepare();p=self.root/'logs/rdp.log';p.write_text('changed')
        with self.assertRaisesRegex(ValueError,'Log digest'):self.assess()
        self.artifact.write_bytes(b'wrong')
        with self.assertRaisesRegex(ValueError,'Candidate artifact digest'):self.assess()

    def test_environment_tamper(self):
        self.prepare();(self.root/'environment.json').write_text('{}')
        with self.assertRaisesRegex(ValueError,'Lab environment digest'):self.assess()

    def test_signature_tamper(self):
        self.prepare();(self.root/'lab.json').write_text('{}')
        with self.assertRaisesRegex(ValueError,'Signature verification'):self.assess()

    def test_expired_evidence(self):
        self.report['created_utc']='2026-12-06T10:00:00Z';self.prepare()
        with self.assertRaisesRegex(ValueError,'Stale'):self.assess()

    def test_wrong_trust_key(self):
        self.prepare()
        with self.assertRaisesRegex(ValueError,'Untrusted public key'):
            lab.assess(self.root,self.policy,self.subject,self.pair,self.artifact,self.keys['reviewer'][1],self.keys['reviewer'][1],now=self.now)

    def test_performance_regression(self):
        self.report['performance'][2]['candidate']['throughput_per_second']=80;self.prepare()
        self.assertEqual(self.assess()['blocking_controls'],['QUAL-009'])

    def test_duplicate_log(self):
        self.report['checks']['rdp']['logs']=self.report['checks']['ssh']['logs'];self.prepare()
        with self.assertRaisesRegex(ValueError,'Evidence reused'):self.assess()

    def test_wrong_subject_and_review(self):
        self.report['subject']['distribution_commit']='f'*40;self.prepare()
        with self.assertRaisesRegex(ValueError,'subject mismatch'):self.assess()
        self.report['subject']=self.subject.copy();self.approval['decision']='REJECT';self.prepare()
        with self.assertRaisesRegex(ValueError,'Independent review rejected'):self.assess()


if __name__=='__main__':unittest.main()
