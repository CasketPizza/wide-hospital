"""Exercise revision2 input, panel, and mode-switch hooks as 32-bit code."""
import json
import struct
import sys
from pathlib import Path
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE
from unicorn.x86_const import *
from experiment import WORK,sha

name = sys.argv[1]
run = WORK/'runs'/name
data = (run/'Hospital.exe').read_bytes()
manifest = json.loads((run/'experiment.json').read_text())
assert sha(data) == manifest['output_sha256']
W=manifest.get('width',1792); SHIFT=(W-640)//2
results = []
def setup(base=0x400000):
    pe = pefile.PE(data=data)
    pe.relocate_image(base)
    uc = Uc(UC_ARCH_X86,UC_MODE_32)
    uc.mem_map(base,(pe.OPTIONAL_HEADER.SizeOfImage+0xfff)&~0xfff)
    uc.mem_write(base,pe.get_memory_mapped_image())
    uc.mem_map(0x20000000,0x100000)
    uc.mem_map(0x30000000,0x10000)
    return uc
def write(uc,addr,values,fmt='<I'):
    uc.mem_write(addr,struct.pack(fmt,*values))
def get(uc,addr,fmt='<I'):
    return struct.unpack(fmt,uc.mem_read(addr,struct.calcsize(fmt)))
def invoke(uc,start,args=(),base=0x400000):
    sp = 0x3000f000
    write(uc,sp,(base+0x1000,*args),'<'+str(len(args)+1)+'I')
    uc.reg_write(UC_X86_REG_ESP,sp)
    uc.emu_start(start,base+0x1000,count=200000)
    assert uc.reg_read(UC_X86_REG_ESP) == sp+4

for base in (0x400000,0x6000000):
    a = lambda va:va-0x400000+base
    if manifest.get('revision',2)>=3:
        uc = setup(base)
        assert get(uc,a(0x4d7ae6),'<2H')==(640,480)
        obj,vtable,present = 0x20000000,0x20001000,0x20002000
        write(uc,a(0x4d806c),(obj,))
        write(uc,obj,(vtable,))
        write(uc,vtable+0x2c,(present,))
        for address in (a(0x48f120),a(0x48f1b0),present):
            uc.mem_write(address,b'\xb8\x01\0\0\0\xc3')
        calls = []
        def presenter(emu,address,size,_):
            if address in (a(0x48f120),present,a(0x48f1b0),a(0x424ee0)):
                calls.append(address)
        uc.hook_add(UC_HOOK_CODE,presenter)
        invoke(uc,a(0x424ed0),base=base)
        assert calls==[a(0x48f120),present,a(0x48f1b0)]
        results.append(dict(test='native startup; full-frame presenter called once with original cursor pair, tiled refresh bypassed',base=hex(base),passed=True))
    # Absolute coordinates must not require disabling immediate cursor drawing.
    uc = setup(base)
    point = 0x20000000
    write(uc,a(0x507f10),(100,200),'<2i')
    write(uc,point,(700,350),'<2i')
    assert get(uc,a(0x4d7f50))[0] == 1
    invoke(uc,a(0x492da0),(point,),base)
    assert get(uc,point,'<2i') == (600,150)
    results.append(dict(test='absolute mouse delta conversion with immediate redraw flag retained',base=hex(base),passed=True))
    for flag,expected in ((0,'deferred'),(1,'immediate')):
        uc = setup(base)
        write(uc,a(0x4d7e08),(1,))
        write(uc,a(0x4d80f4),(1,))
        write(uc,a(0x4d7f50),(flag,))
        write(uc,a(0x507ef8),(0,0,W,504),'<4i')
        write(uc,a(0x507f10),(100,100),'<2i')
        write(uc,a(0x507f80)+4,(1,1,100,100),'<4i')
        uc.mem_write(a(0x4940b0),b'\xc2\x08\x00')
        uc.mem_write(a(0x494100),b'\xb8\x01\x00\x00\x00\xc2\x04\x00')
        route = []
        def cursor_route(emu,address,size,_):
            if address in (a(0x48f553),a(0x48f5d1)):
                route.append('immediate' if address==a(0x48f553) else 'deferred')
                emu.emu_stop()
        uc.hook_add(UC_HOOK_CODE,cursor_route)
        uc.reg_write(UC_X86_REG_ECX,a(0x507f80))
        write(uc,0x3000f000,(base+0x1000,700,350),'<3I')
        uc.reg_write(UC_X86_REG_ESP,0x3000f000)
        uc.emu_start(a(0x48f460),base+0x1000,count=20000)
        assert route==[expected],(flag,route)
    results.append(dict(test='Windows cursor movement selects immediate redraw, unlike v1 shared-flag override',base=hex(base),passed=True))
    uc = setup(base)
    fake_sprites = 0x20001000
    uc.mem_write(fake_sprites,bytes([0,0,0,0,40,48])*256)
    write(uc,a(0x4dccc8),(fake_sprites,))
    write(uc,a(0x4e543c),(13,))
    write(uc,a(0x4d7ae8),(504,),'<H')
    for repeat in range(2):
        invoke(uc,a(0x43bb80),(13,),base)
        for pointer in (0x4c4868,0x4c4a48):
            count = 0
            while uc.mem_read(a(pointer)+count*14+8,1)[0]:
                x,y,x2,y2 = get(uc,a(pointer)+count*14,'<4h')
                assert x == SHIFT+count*40,(count,x)
                assert x2-x == 40 and y2==504
                count += 1
                assert count < 64
            assert count > 0
    results.append(dict(test='panel sprite and hit rectangle centring, repeated layout idempotence',base=hex(base),passed=True))
    if manifest.get('revision',2)>=6:
        write(uc,a(0x4e543c),(13,))
        write(uc,a(0x4e545a),(a(0x4ad1d0),))
        write(uc,a(0x507ed8),(W,504,W,504),'<4I')
        write(uc,a(0x4e10b1),(1,),'<B')
        def status_laid_out(emu,address,size,_):
            if address==a(0x43ee13):
                emu.emu_stop()
        stop_status = uc.hook_add(UC_HOOK_CODE,status_laid_out)
        for repeat in range(2):
            sp = 0x3000f000
            write(uc,sp,(base+0x1000,))
            uc.reg_write(UC_X86_REG_ESP,sp)
            uc.emu_start(a(0x43ecc0),base+0x1000,count=200000)
            assert uc.reg_read(UC_X86_REG_EIP)==a(0x43ee13)
            for index in range(14):
                assert get(uc,a(0x4c4a48)+index*14,'<4h')==(SHIFT+40*index,456,SHIFT+40+40*index,504)
        uc.hook_del(stop_status)
        write(uc,a(0x4e10b1),(0,),'<B')
        results.append(dict(test='pause/status relayout starts at centred X on every rebuild',base=hex(base),passed=True))
        clip_uc=setup(base); fake_panel=0x20001000
        write(clip_uc,a(0x4df000),(fake_panel,))
        write(clip_uc,fake_panel+0x62,(SHIFT+320,456,SHIFT+640,504),'<4h')
        clip_uc.mem_write(a(0x48c470),b'\xc3')
        # Enter through a real patched CALL site with its already-pushed cdecl
        # arguments. A JMP here loses the call return and makes the callee RET
        # into the first argument.
        clip_uc.mem_write(a(0x43d120),b'\x83\xc4\x10\xc3')
        sp=0x3000f000
        write(clip_uc,sp,(SHIFT+320,456,W-(SHIFT+320),48,base+0x1000),'<5I')
        clip_uc.reg_write(UC_X86_REG_ESP,sp)
        clip_uc.emu_start(a(0x43d11b),base+0x1000,count=200000)
        assert clip_uc.reg_read(UC_X86_REG_ESP)==sp+20
        assert get(clip_uc,sp+8)==(320,),'Info text window escaped the panel frame'
        clip_uc.mem_write(a(0x43f1a2),b'\xc3')
        clip_uc.reg_write(UC_X86_REG_EAX,20)
        clip_uc.reg_write(UC_X86_REG_EDX,fake_panel)
        invoke(clip_uc,a(int(manifest['info_panel_wrap_hook'],16)),base=base)
        assert clip_uc.reg_read(UC_X86_REG_ECX)==300,'Info wrapping still used the wide screen edge'
        results.append(dict(test='info text window and wrapping stop at the centred panel frame',base=hex(base),passed=True))
        alias_ref = next(e for e in manifest['revision2_changes'] if e.get('va')=='0x49619c')
        alias = a(0x49619c)+5+struct.unpack('<i',bytes.fromhex(alias_ref['after'])[1:5])[0]
        for dm,vk,lp,key in ((0,0x13,0x450001,0x19),(11,0x13,0x1450001,0x19),
                             (0,0x50,0x190001,0x19),(0,0x90,0x450001,0x45),
                             (2,0x13,0x450001,0x45)):
            key_uc = setup(base)
            write(key_uc,a(0x4e2814),(dm,),'<H')
            frame,sp = 0x3000e000,0x3000f000
            write(key_uc,frame+0x10,(vk,))
            write(key_uc,sp,(base+0x1000,0,0,lp),'<4I')
            key_uc.reg_write(UC_X86_REG_EBP,frame)
            key_uc.reg_write(UC_X86_REG_ESP,sp)
            key_uc.emu_start(alias,base+0x1000,count=20000)
            assert key_uc.reg_read(UC_X86_REG_ESP)==sp+16
            assert get(key_uc,a(0x509658),'<B')==(key,)
            assert get(key_uc,a(0x509670)+key,'<B')==(1,)
            write(key_uc,sp,(base+0x1000,0,0,lp|0x80000000),'<4I')
            key_uc.reg_write(UC_X86_REG_ESP,sp)
            key_uc.emu_start(alias,base+0x1000,count=20000)
            assert get(key_uc,a(0x509670)+key,'<B')==(0,)
        results.append(dict(test='Pause key maps to P only in world/modal mode; keyup clears state; P and Num Lock retained',base=hex(base),passed=True))
    if manifest.get('revision',2)>=5:
        write(uc,a(0x4e543c),(13,))
        write(uc,a(0x4e545a),(a(0x4ad1d0),))
        write(uc,a(0x507ed8),(W,504,W,504),'<4I')
        for pointer in (0x4c4868,0x4c4a48):
            index = 0
            while uc.mem_read(a(pointer)+index*14+8,1)[0]:
                x,y,x2,y2 = get(uc,a(pointer)+index*14,'<4h')
                write(uc,a(pointer)+index*14,(x-SHIFT,y,x2-SHIFT,y2),'<4h')
                index += 1
        for y,pointer in ((0,0x4c4a48),(480,0x4c4868),(0,0x4c4a48),(480,0x4c4868)):
            write(uc,a(0x4e42c6),(456,),'<h')
            write(uc,a(0x507f14),(y,))
            invoke(uc,a(0x43baf0),base=base)
            assert get(uc,a(0x4df000))==(a(pointer),)
            assert get(uc,a(pointer),'<h')==(SHIFT,)
            assert get(uc,a(pointer)+4,'<h')==(SHIFT+40,)
        assert get(uc,a(0x4ad1d0+149*8),'<i')==(SHIFT,)
        assert get(uc,a(0x4acbe0+36*16),'<i')==(253+SHIFT,)
        results.append(dict(test='independently reset normal/hover panel lists normalized idempotently; notification and confirmation text offsets',base=hex(base),passed=True))

    mode_ref = next(e for e in manifest['revision2_changes'] if e.get('va')=='0x42bc61')
    hook = a(0x42bc61)+5+struct.unpack('<i',bytes.fromhex(mode_ref['after'])[1:5])[0]
    uc = setup(base)
    fake_sprites = 0x20001000
    uc.mem_write(fake_sprites,bytes([0,0,0,0,40,48])*256)
    write(uc,a(0x4dccc8),(fake_sprites,))
    uc.mem_write(a(0x490900),b'\xc3')
    uc.mem_write(a(0x490be0),b'\xb8\x01\0\0\0\xc3')
    setups = []
    write(uc,a(0x4de538),(0x20003000,))
    def setup_call(emu,address,size,_):
        if address == a(0x490900):
            sp = emu.reg_read(UC_X86_REG_ESP)
            mode,w,h,pal,variant,zero = get(emu,sp+4,'<6I')
            assert mode==13 and variant==1 and zero==0
            if manifest.get('revision',2)>=3:
                assert pal==0x20003000,'Canvas switch lost current menu palette'
            write(emu,a(0x507ed8),(w,h,w,h),'<4I')
            setups.append((w,h))
    uc.hook_add(UC_HOOK_CODE,setup_call)
    uc.mem_write(a(0x48e5c0),b'\xc3')
    write(uc,a(0x4e5438),(13,))
    write(uc,a(0x4e4f60),(640,))
    write(uc,a(0x4e4f6c),(480,))
    write(uc,a(0x4e4f18),(160,))
    write(uc,a(0x4e4f24),(2204,))
    write(uc,a(0x507ed8),(W,504,W,504),'<4I')
    if manifest.get('revision',2)>=4:
        write(uc,a(0x4dedf2),(2,),'<B')
        write(uc,a(0x4de5e1),(87,),'<B')
        write(uc,a(0x4dede1),(98,162,444,156),'<4h')
    for dm,w,h in ((1,640,480),(2,640,480),(0,W,504),(11,W,504),(13,W,504)):
        write(uc,a(0x4e2814),(dm,),'<H')
        invoke(uc,hook,base=base)
        assert get(uc,a(0x507ed8),'<4I')==(w,h,w,h)
        if dm in (0,11):
            assert get(uc,a(0x4e4f18),'<i')==(160+(640-W)//2,)
            assert get(uc,a(0x4e4f24),'<i')==(2192,)
            assert get(uc,a(0x4e4f60))==(W,)
            assert get(uc,a(0x4e4f6c))==(504,)
    assert setups == [(640,480),(W,504)]
    if manifest.get('revision',2)>=4:
        assert get(uc,a(0x4dede1),'<4h')==(98+SHIFT,174,444,156)
        assert get(uc,a(0x43dcd1))==(177+SHIFT,)
        assert get(uc,a(0x43e248))==(177+SHIFT,)
        for flag,fmt in ((0x4d8100,'<I'),(0x4defd8,'<B')):
            write(uc,a(0x507ed8),(320,200,320,200),'<4I')
            write(uc,a(0x4e2814),(2,),'<H')
            write(uc,a(flag),(1,),fmt)
            invoke(uc,hook,base=base)
            assert get(uc,a(0x507ed8),'<4I')==(320,200,320,200)
            write(uc,a(flag),(0,),fmt)
        assert setups == [(640,480),(W,504)],'Low-res menu was incorrectly recreated'
        results.append(dict(test='low-res menu canvas preserved; active help recentred; popup clear follows HUD',base=hex(base),passed=True))
    results.append(dict(test='legacy canvas/world mode transitions; no redundant reset; focus state ignored',base=hex(base),passed=True))
    if manifest.get('revision',2)>=5:
        uc.mem_write(a(0x490c50),b'\xc3')
        transitions = []
        def world_boundary(emu,address,size,_):
            if address==a(0x490c50):
                write(emu,a(0x507ec4),(0,))
                transitions.append('unlock')
            elif address==a(0x490be0):
                write(emu,a(0x507ec4),(0x20004000,))
                transitions.append('lock')
            elif address==a(0x409a39):
                transitions.append('world_draw')
                emu.emu_stop()
        uc.hook_add(UC_HOOK_CODE,world_boundary)
        write(uc,a(0x4e2814),(0,),'<H')
        for locked in (False,True):
            write(uc,a(0x507ed8),(640,480,640,480),'<4I')
            write(uc,a(0x507ec4),(0x20004000 if locked else 0,))
            transitions.clear()
            sp = 0x3000f000
            write(uc,sp,(base+0x1000,))
            uc.reg_write(UC_X86_REG_ESP,sp)
            uc.emu_start(a(0x409a30),base+0x1000,count=200000)
            assert get(uc,a(0x507ed8),'<4I')==(W,504,W,504)
            assert uc.reg_read(UC_X86_REG_ESP)==sp-4
            assert uc.reg_read(UC_X86_REG_EAX)==504
            assert transitions==(['unlock','lock','world_draw'] if locked else ['lock','unlock','world_draw'])
            assert bool(get(uc,a(0x507ec4))[0])==locked
        results.append(dict(test='synchronous UI return restores wide canvas before first world draw, retaining lock state and displaced prologue',base=hex(base),passed=True))

path = WORK/'evidence'/f'{name}-revision2-verification.json'
path.write_text(json.dumps(results,indent=2))
print(json.dumps(results,indent=2))
