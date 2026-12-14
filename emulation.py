"""External emulator session manager; no ROMs or emulator binaries bundled."""
import argparse
import json
import pathlib
import subprocess
import tempfile
import shutil
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

FORMATS={'st':{'.st','.stx','.msa'},'amiga':{'.adf'}}
def command(machine,exe,rom,disk,config=None):
    if machine not in FORMATS: raise ValueError('Unknown machine')
    for label,p in [('Emulator',exe),('ROM',rom),('Disk',disk)]:
        if not p or not pathlib.Path(p).is_file(): raise ValueError(label+' file not found')
    if pathlib.Path(disk).suffix.lower() not in FORMATS[machine]:
        raise ValueError('Disk format does not match machine')
    exe,rom,disk=[str(pathlib.Path(p).resolve()) for p in (exe,rom,disk)]
    if machine=='st':
        return [exe,'--machine','st','--tos',rom,'--memsize','1','--disk-a',disk,'--protect-floppy','on']
    args=[exe]
    if config:
        if not pathlib.Path(config).is_file(): raise ValueError('UAE configuration not found')
        args+=['-f',str(pathlib.Path(config).resolve())]
    else:
        args+=['-s','cpu_type=68000','-s','chipset=ocs','-s','chipmem_size=2','-s','fastmem_size=0','-s','bogomem_size=0']
    return args+['-s','kickstart_rom_file='+rom,'-s','floppy0='+disk,'-s','floppy0wp=true','-s','use_gui=no']

class Session:
    def __init__(self):
        self.process=None
        self.temp=None
    def running(self):
        return self.process is not None and self.process.poll() is None
    def start(self,machine,exe,rom,disk,config=None):
        if self.running(): raise RuntimeError('An emulator is already running')
        self.cleanup()
        args=command(machine,exe,rom,disk,config)
        self.temp=tempfile.TemporaryDirectory(prefix='insight-')
        try:
            copy=pathlib.Path(self.temp.name)/pathlib.Path(disk).name
            shutil.copyfile(disk,copy)
            args=command(machine,exe,rom,str(copy),config)
            self.process=subprocess.Popen(args,cwd=str(pathlib.Path(exe).resolve().parent))
        except Exception:
            self.cleanup()
            raise
        return args
    def cleanup(self):
        if self.running(): return
        if self.temp: self.temp.cleanup(); self.temp=None
    def stop(self):
        if self.running():
            self.process.terminate()
            try: self.process.wait(timeout=5)
            except subprocess.TimeoutExpired: self.process.kill(); self.process.wait()
        self.cleanup()

def gui():
    root=tk.Tk(); root.title('68K Insight — Emulation workspace'); root.geometry('820x450')
    session=Session()
    settings=pathlib.Path.home()/'.68k-insight-emulation.json'
    try: saved=json.loads(settings.read_text())
    except (OSError,ValueError): saved={}
    machine=tk.StringVar(value='amiga')
    fields={k:tk.StringVar() for k in ('exe','rom','disk','config')}
    status=tk.StringVar(value='Select your emulator, ROM and disk image.')
    frame=ttk.Frame(root,padding=18); frame.pack(fill='both',expand=True); frame.columnconfigure(1,weight=1)
    ttk.Label(frame,text='68K Insight | Emulation',font=('Segoe UI',18)).grid(row=0,column=0,columnspan=3,sticky='w',pady=8)
    ttk.Label(frame,text='Machine').grid(row=1,column=0,sticky='w')
    combo=ttk.Combobox(frame,textvariable=machine,values=['amiga','st'],state='readonly'); combo.grid(row=1,column=1,sticky='w')
    def choose(k):
        types={'exe':[('Windows executable','*.exe'),('All files','*')],'rom':[('ROM images','*.rom *.img *.bin'),('All files','*')],'disk':[('Disk images','*.adf *.st *.stx *.msa')],'config':[('WinUAE config','*.uae')]}
        p=filedialog.askopenfilename(filetypes=types[k])
        if p: fields[k].set(p)
    for row,(k,label) in enumerate([('exe','Emulator executable'),('rom','System ROM'),('disk','Disk image'),('config','Optional WinUAE config')],2):
        ttk.Label(frame,text=label).grid(row=row,column=0,sticky='w',pady=6)
        ttk.Entry(frame,textvariable=fields[k]).grid(row=row,column=1,sticky='ew',padx=8)
        ttk.Button(frame,text='Browse',command=lambda k=k:choose(k)).grid(row=row,column=2)
    def load_profile(_=None):
        for k,v in fields.items(): v.set(saved.get(machine.get(),{}).get(k,''))
    combo.bind('<<ComboboxSelected>>',load_profile); load_profile()
    def start():
        try:
            values={k:v.get() for k,v in fields.items()}
            session.start(machine.get(),**values)
            saved[machine.get()]=values
            try: settings.write_text(json.dumps(saved,indent=2))
            except OSError: pass
            status.set('Emulator launched in separate window. Original disk is protected by a temporary copy.')
        except Exception as e: messagebox.showerror('Launch failed',str(e))
    def stop():
        if session.running() and messagebox.askyesno('Stop emulator','Terminate the emulator? Unsaved changes will be lost.'):
            session.stop(); status.set('Emulator stopped.')
    def analyse():
        subprocess.Popen([__import__('sys').executable,str(pathlib.Path(__file__).with_name('insight.py'))])
    buttons=ttk.Frame(frame); buttons.grid(row=6,column=0,columnspan=3,sticky='w',pady=15)
    for label,fn in [('Boot disk',start),('Stop emulator',stop),('Static analyser',analyse)]:
        ttk.Button(buttons,text=label,command=fn).pack(side='left',padx=5)
    ttk.Label(frame,textvariable=status,wraplength=740).grid(row=7,column=0,columnspan=3,sticky='w')
    ttk.Label(frame,text='Hatari debugger: Alt+Pause (check your build). WinUAE: use its native debugger.\nLive register and memory bridge is not implemented yet.',wraplength=740).grid(row=8,column=0,columnspan=3,sticky='w',pady=12)
    def poll():
        if session.process is not None and not session.running():
            status.set('Emulator exited (code %s).'%session.process.returncode)
            session.cleanup(); session.process=None
        root.after(500,poll)
    def close():
        if session.running() and not messagebox.askyesno('Exit','Stop the running emulator and exit?'): return
        session.stop(); root.destroy()
    root.protocol('WM_DELETE_WINDOW',close); poll(); root.mainloop()

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--machine',choices=FORMATS); p.add_argument('--exe'); p.add_argument('--rom'); p.add_argument('--disk'); p.add_argument('--config'); p.add_argument('--dry-run',action='store_true'); a=p.parse_args()
    if not a.machine: gui()
    elif a.dry_run: print(json.dumps(command(a.machine,a.exe,a.rom,a.disk,a.config)))
    else:
        s=Session()
        try: s.start(a.machine,a.exe,a.rom,a.disk,a.config); s.process.wait()
        finally: s.stop()
