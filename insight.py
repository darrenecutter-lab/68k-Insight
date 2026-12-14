"""68K Insight M1: shared static analysis engine, CLI and desktop UI."""
import argparse, json, struct, pathlib
from collections import deque

def load(path,base=0):
    b=pathlib.Path(path).read_bytes()
    if b[:2]==b'\x60\x1a' and pathlib.Path(path).suffix.lower() in ('.prg','.tos','.ttp'):
        if len(b)<28: raise ValueError('Truncated TOS header')
        t,d,bs,s=struct.unpack_from('>IIII',b,2)
        if 28+t+d+s>len(b): raise ValueError('Truncated TOS executable')
        return b[28:28+t],base,'TOS text (unrelocated)'
    return b,base,'Raw binary'

REGS={'amiga':{0xdff100:'BPLCON0: bitplane control',0xdff096:'DMACON: DMA control',0xdff09a:'INTENA: interrupt enable',0xdff09c:'INTREQ: interrupt request',0xdff080:'COP1LCH: Copper list pointer',0xdff058:'BLTSIZE: start blitter',0xdff180:'COLOR00: palette entry'},'st':{0xff8201:'Video base high',0xff8203:'Video base middle',0xff8260:'Shifter resolution',0xff8800:'PSG register select/read',0xff8802:'PSG data write',0xfffc00:'Keyboard ACIA control/status',0xfffc02:'Keyboard ACIA data'}}
for i in range(16): REGS['st'][0xff8240+2*i]=f'Shifter palette {i}'
for i in range(32): REGS['amiga'][0xdff180+2*i]=f'COLOR{i:02d}: palette entry'
EXPL={'move':'Copy source to destination. MOVE updates N/Z and clears V/C; MOVEA does not change flags.','moveq':'Sign-extend an 8-bit immediate into a data register.','lea':'Calculate an effective address without reading its contents.','jsr':'Push return address and call a subroutine.','bsr':'Push return address and branch to a subroutine.','rts':'Pop return address into PC.','rte':'Return from exception using saved processor state.','dbra':'Decrement low word and branch unless it becomes -1.','jmp':'Transfer execution without pushing a return address.','trap':'Invoke a software exception.'}

def analyse(data,base=0,machine='amiga',entries=None):
    from capstone import Cs,CS_ARCH_M68K,CS_MODE_BIG_ENDIAN,CS_MODE_M68K_000
    from capstone.m68k import M68K_OP_BR_DISP,M68K_OP_MEM
    md=Cs(CS_ARCH_M68K,CS_MODE_BIG_ENDIAN|CS_MODE_M68K_000); md.detail=True
    roots=set(entries or [base]); todo=deque(sorted(roots)); seen={}; refs=[]; warnings=[]
    def valid(a): return base<=a<base+len(data) and not a%2
    while todo:
        a=todo.popleft()
        while valid(a) and a not in seen:
            ins=next(md.disasm(data[a-base:a-base+22],a,count=1),None)
            if not ins or ins.mnemonic.startswith(('dc.','invalid')): break
            m=ins.mnemonic.split('.')[0]; target=None; hw=[]
            for op in ins.operands:
                if op.type==M68K_OP_BR_DISP: target=a+2+op.br_disp.disp
                elif op.type==M68K_OP_MEM:
                    # Absolute operands are exposed as immediate address in Capstone.
                    from capstone.m68k import M68K_AM_ABSOLUTE_DATA_LONG,M68K_AM_ABSOLUTE_DATA_SHORT
                    if op.address_mode in (M68K_AM_ABSOLUTE_DATA_LONG,M68K_AM_ABSOLUTE_DATA_SHORT):
                        v=op.imm & 0xffffff
                        if op.address_mode==M68K_AM_ABSOLUTE_DATA_SHORT and v&0x8000: v|=0xff0000
                        if v in REGS.get(machine,{}): hw.append(REGS[machine][v])
                        if m in ('jsr','jmp'): target=v
            seen[a]={'address':a,'bytes':bytes(ins.bytes).hex(),'mnemonic':ins.mnemonic,'operands':ins.op_str,'explanation':EXPL.get(m,''),'hardware':hw}
            if target is not None:
                refs.append({'source':a,'target':target,'kind':'call' if m in ('jsr','bsr') else 'branch'})
                if valid(target):
                    todo.append(target)
                    if m in ('jsr','bsr'): roots.add(target)
            elif m in ('jsr','jmp'): warnings.append(f'Unresolved indirect transfer at {a:08X}')
            if m in ('rts','rte','rtr','jmp','bra','stop','illegal'): break
            a+=ins.size
    return {'machine':machine,'base':base,'size':len(data),'routines':[{'address':a,'confidence':'entry or direct call candidate'} for a in sorted(roots)],'instructions':[seen[a] for a in sorted(seen)],'references':refs,'warnings':warnings}

def run(path,machine,base,entries=None):
    data,base,fmt=load(path,base); r=analyse(data,base,machine,entries); r['format']=fmt; return r

def gui():
    import tkinter as tk
    from tkinter import ttk,filedialog,messagebox
    root=tk.Tk(); root.title('68K Insight — Milestone 1'); root.geometry('1100x720')
    bar=ttk.Frame(root,padding=8); bar.pack(fill='x'); machine=tk.StringVar(value='amiga'); base=tk.StringVar(value='0x0'); state={}
    ttk.Label(bar,text='Machine').pack(side='left'); ttk.Combobox(bar,textvariable=machine,values=['amiga','st','generic'],state='readonly',width=12).pack(side='left'); ttk.Label(bar,text='Load address').pack(side='left',padx=8); ttk.Entry(bar,textvariable=base,width=12).pack(side='left')
    panes=ttk.Panedwindow(root,orient='horizontal'); panes.pack(fill='both',expand=True); left=ttk.Frame(panes); right=ttk.Frame(panes); panes.add(left,weight=1); panes.add(right,weight=4)
    ttk.Label(left,text='Routine candidates').pack(); routines=tk.Listbox(left); routines.pack(fill='both',expand=True)
    tree=ttk.Treeview(right,columns=('address','bytes','instruction','operands'),show='headings'); widths=(100,140,100,340)
    for c,w in zip(tree['columns'],widths): tree.heading(c,text=c.title()); tree.column(c,width=w)
    scroll=ttk.Scrollbar(right,command=tree.yview); tree.configure(yscrollcommand=scroll.set); scroll.pack(side='right',fill='y'); tree.pack(fill='both',expand=True)
    info=tk.Text(root,height=7,wrap='word'); info.pack(fill='x'); status=tk.StringVar(value='Open a raw binary or TOS executable.'); ttk.Label(root,textvariable=status).pack(fill='x')
    def open_file():
        p=filedialog.askopenfilename();
        if not p:return
        try: r=run(p,machine.get(),int(base.get(),0))
        except Exception as e: messagebox.showerror('Analysis failed',str(e)); return
        state['report']=r; tree.delete(*tree.get_children()); routines.delete(0,'end'); state['rows']={}
        for x in r['instructions']:
            k=f"{x['address']:08X}"; state['rows'][k]=x; tree.insert('', 'end',iid=k,values=(k,x['bytes'],x['mnemonic'],x['operands']))
        for x in r['routines']: routines.insert('end',f"{x['address']:08X}")
        status.set(f"{r['format']} | {len(r['instructions'])} instructions | {len(r['routines'])} routine candidates | {len(r['warnings'])} warnings")
    def select(_):
        if tree.selection():
            x=state['rows'][tree.selection()[0]]; info.delete('1.0','end'); info.insert('end',x['explanation'] or 'No explanation available yet.'); info.insert('end','\n'+'\n'.join(x['hardware']))
    def jump(_):
        if routines.curselection():
            k=routines.get(routines.curselection()[0]);
            if tree.exists(k): tree.selection_set(k); tree.see(k)
    def export():
        if 'report' not in state:return
        p=filedialog.asksaveasfilename(defaultextension='.json');
        if p:pathlib.Path(p).write_text(json.dumps(state['report'],indent=2))
    tree.bind('<<TreeviewSelect>>',select); routines.bind('<<ListboxSelect>>',jump); ttk.Button(bar,text='Open & analyse',command=open_file).pack(side='left',padx=8); ttk.Button(bar,text='Export JSON',command=export).pack(side='left'); root.mainloop()

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('file',nargs='?'); p.add_argument('--machine',choices=['st','amiga','generic'],default='amiga'); p.add_argument('--base',type=lambda x:int(x,0),default=0); p.add_argument('--entry',type=lambda x:int(x,0),action='append'); p.add_argument('--output'); a=p.parse_args()
    if not a.file:gui()
    else:
        s=json.dumps(run(a.file,a.machine,a.base,a.entry),indent=2)
        if a.output:pathlib.Path(a.output).write_text(s)
        else:print(s)
