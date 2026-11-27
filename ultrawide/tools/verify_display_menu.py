"""Exercise the injected direct Display menu callbacks as x86."""
import json,struct,sys
from pathlib import Path
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_ESP,UC_X86_REG_EIP
from revision2 import pefile
from experiment import WORK,sha

run=WORK/'runs'/sys.argv[1]
data=(run/'Hospital.exe').read_bytes()
manifest=json.loads((run/'experiment.json').read_text())
assert sha(data)==manifest['output_sha256']
assert manifest.get('display_menu_direct_profiles')
assert not manifest.get('display_menu_selector')

for base in (0x400000,0x6000000):
    a=lambda va:va-0x400000+base
    pe=pefile.PE(data=data); pe.relocate_image(base)
    u=Uc(UC_ARCH_X86,UC_MODE_32)
    u.mem_map(base,(pe.OPTIONAL_HEADER.SizeOfImage+0xfff)&~0xfff)
    u.mem_write(base,pe.get_memory_mapped_image())
    u.mem_map(0x20000000,0x10000)
    u.mem_map(0x30000000,0x10000)
    table=0x20000000
    original=[0x20001000+i*16 for i in range(119)]
    for i,p in enumerate(original):
        u.mem_write(table+i*4,struct.pack('<I',p))
    u.mem_write(a(0x4daf84),struct.pack('<I',table))
    # Transition callbacks require a successful slot-99 save before exiting.
    u.mem_write(a(0x45b1e0),b'\xb8\x01\x00\x00\x00\xc3')

    def invoke(va):
        sp=0x3000f000
        u.mem_write(sp,struct.pack('<I',base+0x1000))
        u.reg_write(UC_X86_REG_ESP,sp)
        u.emu_start(a(va),base+0x1000,count=100000)
        assert u.reg_read(UC_X86_REG_ESP)==sp+4
        assert u.reg_read(UC_X86_REG_EIP)==base+0x1000

    invoke(int(manifest['zoom_hooks']['menu_install'],16))
    fake=a(0x545980)
    assert struct.unpack('<I',u.mem_read(a(0x4daf84),4))[0]==fake
    assert u.mem_read(fake,100)==u.mem_read(table,100)
    assert u.mem_read(a(0x4c5537),1)==b'\x0d'
    assert struct.unpack('<H',u.mem_read(a(0x4c553b),2))==(21,)
    assert u.mem_read(a(0x4c557c),3)==bytes((1,1,25))
    for i,callback in enumerate(manifest['zoom_hooks']['direct_display_restarts']):
        item=0x4c5590+i*20
        assert u.mem_read(a(item),3)==bytes((1,1,119+i))
        assert struct.unpack('<I',u.mem_read(a(item+16),4))[0]==a(int(callback,16))
        assert struct.unpack('<I',u.mem_read(fake+(119+i)*4,4))[0]==a(0x545b90+i*0x18)

    # Menu rebuild wrapper must temporarily put the original separator back.
    u.mem_write(a(0x426a10),b'\xc3')
    invoke(int(manifest['zoom_hooks']['menu_setup'],16))
    assert struct.unpack('<I',u.mem_read(fake+25*4,4))[0]==original[25]

    # Stub the dynamically resolved APIs and capture WinExec's command.
    loadlib=base+0x1100; getproc=base+0x1120; winexec=base+0x1140
    u.mem_write(loadlib,b'\xb8'+struct.pack('<I',0x1234)+b'\xc2\x04\x00')
    u.mem_write(getproc,b'\xb8'+struct.pack('<I',winexec)+b'\xc2\x08\x00')
    u.mem_write(winexec,b'\xb8\x21\x00\x00\x00\xc2\x08\x00')
    u.mem_write(a(0x51c4ec),struct.pack('<I',loadlib))
    u.mem_write(a(0x51c518),struct.pack('<I',getproc))
    captured=[]
    def at_winexec(uc,address,size,_):
        if address!=winexec:return
        sp=uc.reg_read(UC_X86_REG_ESP)
        ptr,show=struct.unpack('<2I',uc.mem_read(sp+4,8))
        raw=bytes(uc.mem_read(ptr,80)); captured.append((raw.split(b'\0',1)[0],show))
    u.hook_add(UC_HOOK_CODE,at_winexec)
    expected=(b'cmd.exe /c Restart-Display-After-Exit.cmd --aspect 4:3',
              b'cmd.exe /c Restart-Display-After-Exit.cmd --aspect 16:10',
              b'cmd.exe /c Restart-Display-After-Exit.cmd --aspect 16:9',
              b'cmd.exe /c Restart-Display-After-Exit.cmd --aspect 21:9',
              b'cmd.exe /c Restart-Display-After-Exit.cmd --aspect 32:9',
              b'cmd.exe /c Restart-Display-After-Exit.cmd --display Windowed',
              b'cmd.exe /c Restart-Display-After-Exit.cmd --display Fullscreen',
              b'cmd.exe /c Restart-Display-After-Exit.cmd --filter nearest',
              b'cmd.exe /c Restart-Display-After-Exit.cmd --filter bilinear')
    for callback in manifest['zoom_hooks']['direct_display_restarts']:
        invoke(int(callback,16))
    assert captured==[(command,0) for command in expected]
    # -L<saved level> -G99 uses direct startup but must load rather than create.
    u.mem_write(a(0x403480),b'\xc3')
    u.mem_write(a(0x4de16a),b'\x63')
    u.mem_write(a(0x4c05b8),b'\x01')
    invoke(int(manifest['zoom_hooks']['startup_direct_load'],16))
    assert u.mem_read(a(0x4c05b8),1)==b'\x00'
    u.mem_write(a(0x4de16a),b'\x00')
    u.mem_write(a(0x4c05b8),b'\x01')
    invoke(int(manifest['zoom_hooks']['startup_direct_load'],16))
    assert u.mem_read(a(0x4c05b8),1)==b'\x01'
    print(json.dumps(dict(base=hex(base),items=13,text_table='private',selector_callback=False,direct_restarts=9,slot99_save=True,native_direct_load=True,quit_state=3)))

assert (run/'Display-Selector-After-Exit.cmd').exists()
assert (run/'Restart-Display-After-Exit.cmd').exists()
assert (run/'Shaders'/'IntegerSharp.glsl').exists()
