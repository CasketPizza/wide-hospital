"""Exercise the main-menu empty-save Load Game guard as relocated x86."""
import json,struct,sys
from pathlib import Path
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_ESP,UC_X86_REG_EIP,UC_X86_REG_EAX
from revision2 import pefile
from experiment import WORK,sha

run=WORK/'runs'/sys.argv[1]
data=(run/'Hospital.exe').read_bytes()
manifest=json.loads((run/'experiment.json').read_text())
assert sha(data)==manifest['output_sha256']
guard=int(manifest['zoom_hooks']['empty_load_guard'],16)

for base in (0x400000,0x6000000):
    a=lambda va:va-0x400000+base
    pe=pefile.PE(data=data); pe.relocate_image(base)
    u=Uc(UC_ARCH_X86,UC_MODE_32)
    u.mem_map(base,(pe.OPTIONAL_HEADER.SizeOfImage+0xfff)&~0xfff)
    u.mem_write(base,pe.get_memory_mapped_image())
    u.mem_map(0x20000000,0x10000)
    slots=[]; sounds=[]; mouse=[]

    def run(valid_slot):
        slots.clear(); sounds.clear(); mouse.clear()
        sp=0x2000f000
        # Parent draw_main_menu frame: return address, 0x88 locals, EBX/ESI/EDI/EBP.
        u.mem_write(sp,struct.pack('<I',base+0x1000))
        entry_sp=sp-0x88-16
        u.reg_write(UC_X86_REG_ESP,entry_sp)
        u.reg_write(UC_X86_REG_EIP,a(guard))
        def hook(uc,address,size,user):
            if address==a(0x45b0d0):
                slot=struct.unpack('<I',uc.mem_read(uc.reg_read(UC_X86_REG_ESP)+4,4))[0]
                slots.append(slot); uc.reg_write(UC_X86_REG_EAX,1 if slot==valid_slot else 0)
                ret=struct.unpack('<I',uc.mem_read(uc.reg_read(UC_X86_REG_ESP),4))[0]
                uc.reg_write(UC_X86_REG_ESP,uc.reg_read(UC_X86_REG_ESP)+4); uc.reg_write(UC_X86_REG_EIP,ret)
            elif address==a(0x42d0b0):
                p=uc.reg_read(UC_X86_REG_ESP); sounds.append(struct.unpack('<4i',uc.mem_read(p+4,16)))
                ret=struct.unpack('<I',uc.mem_read(p,4))[0]
                uc.reg_write(UC_X86_REG_ESP,p+4); uc.reg_write(UC_X86_REG_EIP,ret)
            elif address==a(0x48e640):
                mouse.append(True); p=uc.reg_read(UC_X86_REG_ESP)
                ret=struct.unpack('<I',uc.mem_read(p,4))[0]
                uc.reg_write(UC_X86_REG_ESP,p+4); uc.reg_write(UC_X86_REG_EIP,ret)
            elif address in (a(0x418cd4),base+0x1000): uc.emu_stop()
        h=u.hook_add(UC_HOOK_CODE,hook)
        u.emu_start(a(guard),base+0x2000,count=100000)
        u.hook_del(h)
        return u.reg_read(UC_X86_REG_ESP),u.reg_read(UC_X86_REG_EIP)

    sp,eip=run(None)
    assert slots==list(range(30))
    assert sounds==[(10,8,-1,-1)] and not mouse
    assert u.mem_read(a(0x4de05a),1)==b'\x04'
    assert sp==0x2000f004 and eip==base+0x1000

    sp,eip=run(7)
    assert slots==list(range(8)) and not sounds and mouse==[True]
    assert eip==a(0x418cd4)
    print(json.dumps(dict(base=hex(base),empty_slots_checked=30,empty_returns_to_menu=True,valid_slot=7,valid_continues=True)))
