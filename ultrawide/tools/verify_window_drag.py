"""Exercise border dragging and the confirmed native quit state at both bases."""
import json
import struct
import sys
from revision2 import pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32
from unicorn.x86_const import UC_X86_REG_ESP, UC_X86_REG_EIP
from experiment import WORK

run=WORK/'runs'/sys.argv[1]
manifest=json.loads((run/'experiment.json').read_text())
for base in (0x400000,0x6000000):
    a=lambda va:va-0x400000+base
    pe=pefile.PE(str(run/'Hospital.exe')); pe.relocate_image(base)
    u=Uc(UC_ARCH_X86,UC_MODE_32)
    u.mem_map(base,(pe.OPTIONAL_HEADER.SizeOfImage+4095)&~4095)
    u.mem_write(base,pe.get_memory_mapped_image())
    u.mem_map(0x30000000,0x10000)
    def put(va,*v,fmt='I'): u.mem_write(a(va),struct.pack('<'+fmt*len(v),*v))
    def get(va): return struct.unpack('<2h',u.mem_read(a(va),4))
    win=0x545400
    put(win,300,100,0,0,240,180,fmt='h')
    put(win+0x14,0x60,fmt='H')
    put(0x507ed8,1792,504)
    # Original handler marks a sentinel. Drag paths must not call controls.
    u.mem_write(a(0x47e170),b'\xc6\x05'+struct.pack('<I',a(0x5453f0))+b'\x01\xc3')
    def frame(x,y,press,held):
        put(0x507f10,x,y); put(0x507f27,press,fmt='B'); put(0x507f2a,held,fmt='B')
        put(0x5453f0,0,fmt='B')
        sp=0x3000f000
        u.mem_write(sp,struct.pack('<3I',base+0x1000,0,a(win)))
        u.reg_write(UC_X86_REG_ESP,sp)
        u.emu_start(a(int(manifest['zoom_hooks']['window_drag'],16)),base+0x1000,count=10000)
        assert u.reg_read(UC_X86_REG_ESP)==sp+4
        assert u.reg_read(UC_X86_REG_EIP)==base+0x1000
        return bytes(u.mem_read(a(0x5453f0),1))==b'\x01'
    assert frame(400,180,1,1), 'Interior control was intercepted'
    assert not frame(310,140,1,1), 'Inner silver frame did not capture'
    assert frame(310,140,0,0), 'Inner-frame release did not return to native controls'
    assert frame(316,140,1,1), 'Window content next to frame was intercepted'
    assert not frame(302,140,1,1), 'Left border did not capture'
    assert not frame(402,170,0,1)
    assert get(win)==(400,130)
    assert frame(402,170,0,0), 'Release did not return to native controls'
    assert not frame(500,132,1,1), 'Top border did not capture'
    assert not frame(600,172,0,1)
    assert get(win)==(500,170)
    assert frame(600,172,0,0)
    assert frame(502,200,0,0), 'Hover must not drag'
    # Confirmation overdraw uses a separate absolute text rectangle. Translate
    # that rectangle by the same displacement as the frame on every draw.
    u.mem_write(a(0x48c470),b'\xc3')
    put(win,300,100,fmt='h'); put(win+0x14,0x60,fmt='H')
    def text_rect():
        sp=0x3000f000
        u.mem_write(sp,struct.pack('<7I',base+0x1000,310,110,220,120,0,a(win)))
        u.reg_write(UC_X86_REG_ESP,sp)
        u.emu_start(a(int(manifest['zoom_hooks']['confirmation_text'],16)),base+0x1000,count=10000)
        assert u.reg_read(UC_X86_REG_ESP)==sp+4
        return struct.unpack('<4I',u.mem_read(sp+4,16))
    assert text_rect()==(310,110,220,120)
    put(win,400,130,fmt='h'); put(win+0x14,0,fmt='H')
    assert text_rect()==(410,140,220,120)
    assert text_rect()==(410,140,220,120), 'Text translation accumulated between frames'
    # Execute the changed store rather than only checking its bytes.
    u.emu_start(a(0x45846b),a(0x458474),count=2)
    assert struct.unpack('<H',u.mem_read(a(0x4dcb78),2))==(3,)
    print(json.dumps(dict(base=hex(base),border_drag=True,controls_preserved=True,quit_state=3)))
