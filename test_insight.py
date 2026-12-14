import unittest,tempfile,pathlib,struct
from insight import load,analyse
class Tests(unittest.TestCase):
 def test_loader(self):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d)/'demo.prg'; p.write_bytes(struct.pack('>HIIIIIIH',0x601a,2,0,0,0,0,0,1)+bytes.fromhex('4e75')); self.assertEqual(load(p)[0],bytes.fromhex('4e75'))
 def test_calls(self):
  r=analyse(bytes.fromhex('61044e754e714e75')); self.assertEqual([x['address'] for x in r['routines']],[0,6])
 def test_hardware(self):
  r=analyse(bytes.fromhex('33fc012300dff1804e75')); self.assertIn('COLOR00',str(r['instructions'][0]['hardware']))
if __name__=='__main__':unittest.main()
