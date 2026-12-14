import tempfile, pathlib, unittest
from emulation import command
class EmulationTests(unittest.TestCase):
    def test_formats(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)
            for n in ('emu.exe','rom.img','disk.stx','disk.adf'): (p/n).touch()
            args=command('st',p/'emu.exe',p/'rom.img',p/'disk.stx')
            self.assertIn('--disk-a',args)
            self.assertIn('--protect-floppy',args)
            args=command('amiga',p/'emu.exe',p/'rom.img',p/'disk.adf')
            self.assertTrue(any(x.startswith('floppy0=') for x in args))
            with self.assertRaises(ValueError): command('st',p/'emu.exe',p/'rom.img',p/'disk.adf')
