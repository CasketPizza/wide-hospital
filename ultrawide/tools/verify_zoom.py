"""Run zoom hooks as x86: guarded pixels, fixed HUD, pointer and wheel mapping."""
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
colour_mode = bool(manifest.get('colour_filter_enabled'))
W=manifest.get('width',1792); CX=W//2; PANEL=(W-640)//2
assert sha(data)==manifest['output_sha256']
results = []
native = manifest.get('zoom_native_index',0)
maximum = len(manifest['zoom_levels'])-1
assert all(manifest['zoom_levels'][i][0]/manifest['zoom_levels'][i+1][0]<1.2
           for i in range(native)), 'Zoom-out step exceeds 20% change in visible width'
for base in (0x400000,0x6000000):
    a = lambda x:x-0x400000+base
    def setup():
        pe = pefile.PE(data=data)
        pe.relocate_image(base)
        uc = Uc(UC_ARCH_X86,UC_MODE_32)
        uc.mem_map(base,(pe.OPTIONAL_HEADER.SizeOfImage+0xfff)&~0xfff)
        uc.mem_write(base,pe.get_memory_mapped_image())
        uc.mem_map(0x20000000,0x200000)
        uc.mem_map(0x30000000,0x10000)
        if colour_mode:
            uc.mem_write(a(0x4de538),struct.pack('<I',0x201f0000))
            uc.mem_write(0x201f0000,bytes((i*3+j)%64 for i in range(256) for j in range(3)))
            uc.mem_write(a(0x507ec8),struct.pack('<I',0x201e0000))
            uc.mem_write(0x201e0000,bytes(range(256))*256)
        return uc
    def put(uc,va,*values,fmt='I'):
        uc.mem_write(a(va),struct.pack('<'+str(len(values))+fmt,*values))
    def get(uc,va,count=1,fmt='I'):
        return struct.unpack('<'+str(count)+fmt,uc.mem_read(a(va),count*struct.calcsize(fmt)))
    def invoke(uc,key):
        sp = 0x3000f000
        uc.mem_write(sp,struct.pack('<I',base+0x1000))
        uc.reg_write(UC_X86_REG_ESP,sp)
        uc.emu_start(a(int(manifest['zoom_hooks'][key],16)),base+0x1000,count=100000000 if colour_mode else 30000000)
        assert uc.reg_read(UC_X86_REG_ESP)==sp+4,(key,'stack')
        assert uc.reg_read(UC_X86_REG_EIP)==base+0x1000,(key,'instruction limit')
    mouse = (2*W//3,300,5*W//9,200,W//3,450)
    width,height,pitch = W,504,W+16
    source = bytes((x//8+y*3)%251 for y in range(height) for x in range(width))
    for level,(cw,ch,sx,sy) in enumerate(manifest['zoom_levels']):
        if cw>=width:
            continue
        uc = setup()
        for va in (0x47ba30,0x43b8d0,0x47bd40):
            uc.mem_write(a(va),b'\xc3')
        put(uc,0x4e543c,13)
        put(uc,0x4e2814,0,fmt='H')
        put(uc,0x507ed8,width,height,pitch,height)
        put(uc,0x507ec4,0x20000000)
        if colour_mode:
            put(uc,0x4de538,0x201f0000)
            uc.mem_write(0x201f0000,bytes((i*3+j)%64 for i in range(256) for j in range(3)))
        put(uc,0x545000,level)
        put(uc,0x507f08,*mouse,fmt='i')
        uc.mem_write(0x20000000,b'\xa5'*0x200000)
        for y in range(height):
            uc.mem_write(0x20000000+y*pitch,source[y*width:(y+1)*width])
        uc.mem_write(a(0x548000)+width*height,b'\x5a'*32)
        mapped = tuple((sx+v*cw//width) if i%2==0 else (sy+v*ch//height) for i,v in enumerate(mouse))
        calls = []
        def observe(emu,address,size,_):
            if address==a(0x47ba30):
                assert get(emu,0x507f08,6,'i')==mapped
                calls.append('world')
            elif address==a(0x43b8d0):
                assert get(emu,0x507f08,6,'i')==mouse
                if not colour_mode:
                    assert emu.mem_read(0x20000000,1)==source[sy*width+sx:sy*width+sx+1]
                for y in range(456,504):
                    emu.mem_write(0x20000000+y*pitch+PANEL,b'\xad'*640)
                calls.append('hud')
            elif address==a(0x47bd40):
                assert get(emu,0x507f08,6,'i')==mapped
                calls.append('ray')
        for va in (0x47ba30,0x43b8d0,0x47bd40):
            uc.hook_add(UC_HOOK_CODE,observe,begin=a(va),end=a(va))
        invoke(uc,'begin')
        assert get(uc,0x545004)==(1,)
        invoke(uc,'compose')
        assert get(uc,0x507f08,6,'i')==mouse
        for y in range(height):
            expected = bytes(source[(sy+y*ch//height)*width+sx+x*cw//width] for x in range(width))
            if y>=456:
                expected = expected[:PANEL]+b'\xad'*640+expected[PANEL+640:]
            actual=bytes(uc.mem_read(0x20000000+y*pitch,width))
            if not colour_mode:
                assert actual==expected,(base,level,y,get(uc,0x54526c),next((i,x,z) for i,(x,z) in enumerate(zip(actual,expected)) if x!=z),actual[:1],expected[:1])
            assert bytes(uc.mem_read(0x20000000+y*pitch+width,pitch-width))==b'\xa5'*(pitch-width)
        assert bytes(uc.mem_read(0x20000000+height*pitch,32))==b'\xa5'*32
        assert bytes(uc.mem_read(a(0x548000)+width*height,32))==b'\x5a'*32
        invoke(uc,'map_cursor')
        assert get(uc,0x507f08,6,'i')==mouse
        assert calls==['world','hud','ray']
        results.append(dict(test='pixel-exact world crop/nearest scale; HUD after composition; native pointer restored; source ray mapping; pitch/end guards',base=hex(base),level=level,passed=True))

    uc = setup()
    put(uc,0x4e543c,13)
    put(uc,0x4e2814,0,fmt='H')
    put(uc,0x507ed8,W,504,W,504)
    put(uc,0x507f10,CX,200)
    put(uc,0x4e42c6,456,fmt='H')
    put(uc,0x4db1b0,0)
    def wheel(delta):
        sp = 0x3000f000
        uc.mem_write(sp,struct.pack('<5I',base+0x1000,1,0x20a,(delta&0xffff)<<16,0))
        uc.reg_write(UC_X86_REG_ESP,sp)
        uc.emu_start(a(0x49617d),base+0x1000,count=100000)
        assert uc.reg_read(UC_X86_REG_ESP)==sp+20
    wheel(60); assert get(uc,0x545000)==(native,)
    wheel(60); assert get(uc,0x545000)==(native+1,)
    wheel(2400); assert get(uc,0x545000)==(maximum,)
    wheel(120); assert get(uc,0x545000)==(maximum,)
    wheel(-120); assert get(uc,0x545000)==(maximum-1,)
    put(uc,0x507f10,CX,478)
    wheel(120); assert get(uc,0x545000)==(maximum-1,),'HUD wheel changed zoom'
    put(uc,0x507f10,CX,200)
    put(uc,0x4e11be,1,fmt='H')
    wheel(120); assert get(uc,0x545000)==(maximum-1,),'Placement wheel changed zoom'
    put(uc,0x4e11be,0,fmt='H')
    put(uc,0x4e2814,9,fmt='H')
    wheel(120); assert get(uc,0x545000)==(maximum-1,),'Fax wheel changed zoom'
    put(uc,0x4e2814,0,fmt='H')
    wheel(-(maximum+1)*120); assert get(uc,0x545000)==(0,)
    results.append(dict(test='native WM_MOUSEWHEEL dispatch: partial detents, both directions, limits, HUD/placement/fax exclusions and stdcall stack',base=hex(base),passed=True))
    # A wheel step moves the real camera so the cursor-aimed world point lands at screen centre.
    cursor_x=W//4
    put(uc,0x545000,native); put(uc,0x545080,0); put(uc,0x507f10,cursor_x,200)
    put(uc,0x4e5202,0,fmt='B')
    put(uc,0x4e4f18,1000); put(uc,0x4e4f30,1000); put(uc,0x4e4f24,2000); put(uc,0x4e4f3c,2000)
    old=manifest['zoom_levels'][native]
    wheel(120)
    new=manifest['zoom_levels'][native+1]
    ox,oy=get(uc,0x545084,2,'i')
    cx=get(uc,0x4e4f18,fmt='i')[0]; px=get(uc,0x4e4f30,fmt='i')[0]
    cy=get(uc,0x4e4f24,fmt='i')[0]; py=get(uc,0x4e4f3c,fmt='i')[0]
    assert (cx,px)==(1000+old[2]+cursor_x*old[0]//W-new[0]//2,)*2
    assert (cy,py)==(2000+old[3]+200*old[1]//504-new[1]//2,)*2
    assert (cx+ox+new[0]//2,cy+oy+new[1]//2)==(1000+old[2]+cursor_x*old[0]//W,2000+old[3]+200*old[1]//504)
    assert (ox,oy)==(0,0)
    assert get(uc,0x545080)==(1,)
    # The same calculation must work from the map-wide 10% level, whose table origin is negative.
    deep_cursor=5*W//6
    put(uc,0x545000,0); put(uc,0x545080,0); put(uc,0x507f10,deep_cursor,300)
    assert get(uc,0x545080)==(0,)
    put(uc,0x4e4f18,1000); put(uc,0x4e4f30,1000); put(uc,0x4e4f24,2000); put(uc,0x4e4f3c,2000)
    old=manifest['zoom_levels'][0]
    wheel(120)
    new=manifest['zoom_levels'][1]
    cx=get(uc,0x4e4f18,fmt='i')[0]; cy=get(uc,0x4e4f24,fmt='i')[0]
    assert (cx,cy)==(1000+old[2]+deep_cursor*old[0]//W-new[0]//2,2000+old[3]+300*old[1]//504-new[1]//2),((cx,cy),old,new,get(uc,0x545000))
    assert (cx+new[0]//2,cy+new[1]//2)==(1000+old[2]+deep_cursor*old[0]//W,2000+old[3]+300*old[1]//504)
    results.append(dict(test='wheel step centres the cursor-aimed world coordinate at native and 10% overview levels by moving both live camera fields',base=hex(base),passed=True))
    # Right drag pans a zoomed normal-world crop and consumes its mouse movement.
    uc = setup()
    marker=0x4f0000
    original=b'\xc6\x05'+struct.pack('<I',a(marker))+b'\x01\xe9'+struct.pack('<i',a(0x49640c)-(a(0x49618f)+12))
    uc.mem_write(a(0x49618f),original)
    uc.mem_write(0x30001000,b'\xc2\x08\x00')
    put(uc,0x5450b8,0x30001000)
    uc.mem_write(a(0x51c610),struct.pack('<I',0x30001000))
    put(uc,0x4e543c,13); put(uc,0x4e2814,0,fmt='H'); put(uc,0x507ed8,W,504,W,504)
    put(uc,0x4e42c6,456,fmt='H'); put(uc,0x545000,native+1)
    put(uc,0x4e4f18,500); put(uc,0x4e4f30,500); put(uc,0x4e4f24,600); put(uc,0x4e4f3c,600)
    start=manifest['zoom_levels'][native+1]
    put(uc,0x545018,start[2],start[3],fmt='i')
    def pointer_message(message,x,y):
        sp=0x3000f000
        uc.mem_write(sp,struct.pack('<5I',base+0x1000,1,message,0,(y<<16)|x))
        uc.reg_write(UC_X86_REG_ESP,sp)
        uc.emu_start(a(0x49617d),base+0x1000,count=100000)
        assert uc.reg_read(UC_X86_REG_ESP)==sp+20
    middle_x=3*W//4
    pointer_message(0x207,middle_x,300)
    assert get(uc,0x4e4f18,fmt='i')==(500+(middle_x-CX)*start[0]//W,)
    assert get(uc,0x4e4f30,fmt='i')==get(uc,0x4e4f18,fmt='i')
    assert get(uc,0x4e4f24,fmt='i')==(600+(300-252)*start[1]//504,)
    assert get(uc,0x4e4f3c,fmt='i')==get(uc,0x4e4f24,fmt='i')
    pointer_message(0x209,middle_x,300)
    assert get(uc,0x545000)==(native,)
    assert get(uc,0x545084,2,'i')==(0,0)
    results.append(dict(test='middle click centres cursor world point; middle double-click resets native zoom',base=hex(base),passed=True))
    put(uc,0x545000,native+1); put(uc,0x545080,0)
    put(uc,0x4e4f18,500); put(uc,0x4e4f30,500); put(uc,0x4e4f24,600); put(uc,0x4e4f3c,600)
    anchor=CX+4; moved=anchor-100
    pointer_message(0x204,anchor,200)
    assert get(uc,0x545094)==(1,)
    put(uc,marker,0,fmt='B')
    pointer_message(0x200,moved,200)
    assert get(uc,0x4e4f18,fmt='i')==(500+100*start[0]//W,)
    assert get(uc,0x4e4f30,fmt='i')==(500+100*start[0]//W,)
    assert get(uc,0x4e4f24,fmt='i')==(600,)
    assert get(uc,0x4e4f3c,fmt='i')==(600,)
    assert get(uc,marker,fmt='B')==(0,)
    held=get(uc,0x4e4f18,fmt='i')[0]
    pointer_message(0x200,anchor,200)  # SetCursorPos-generated return to anchor
    assert get(uc,0x4e4f18,fmt='i')==(held,)
    pointer_message(0x200,moved,200)  # next physical movement must accumulate
    assert get(uc,0x4e4f18,fmt='i')==(held+100*start[0]//W,)
    pointer_message(0x205,moved,200)
    assert get(uc,0x545094)==(0,)
    results.append(dict(test='right-button drag pans normal-world zoom through the full camera range, locks the OS cursor and consumes drag movement',base=hex(base),passed=True))
    # Building uses the native render scale even with a zoom preference stored.
    # A click (including small hand jitter) must replay exactly one down and up.
    put(uc,0x4e11be,1,fmt='H')
    messages=[]
    def native_message(emu,address,size,_):
        messages.append(emu.reg_read(UC_X86_REG_EAX))
    observer=uc.hook_add(UC_HOOK_CODE,native_message,begin=a(0x49618f),end=a(0x49618f))
    pointer_message(0x204,anchor,200)
    pointer_message(0x200,anchor+2,201)
    pointer_message(0x205,anchor+2,201)
    assert messages==[0x200,0x204,0x205],messages
    messages.clear()
    before=get(uc,0x4e4f18,fmt='i')[0]
    pointer_message(0x204,anchor,200)
    pointer_message(0x200,moved,200)
    pointer_message(0x200,anchor,200)
    pointer_message(0x205,anchor,200)
    assert messages==[],messages
    assert get(uc,0x4e4f18,fmt='i')==(before+100,)
    uc.hook_del(observer)
    put(uc,0x4e11be,0,fmt='H')
    results.append(dict(test='building: click with jitter replays one native rotation click; threshold drag pans at native scale with no rotation or warp reversal',base=hex(base),passed=True))
    # Edge movement is consumed before the native viewport-limited edge handler and scrolls the active zoom view each frame.
    pointer_message(0x200,W-1,200)
    assert get(uc,marker,fmt='B')==(1,)
    put(uc,0x507f10,W-1,200)
    before=get(uc,0x4e4f18,fmt='i')[0]
    invoke(uc,'edge_scroll')
    assert get(uc,0x4e4f18,fmt='i')==(before+8*start[0]//W,)
    assert get(uc,0x507f10,2,'i')==(W-1,200)
    put(uc,0x507f10,0,200)
    invoke(uc,'edge_scroll')
    assert get(uc,0x4e4f18,fmt='i')==(before,)
    # Deep overview follows the same input but moves its virtual full-map crop.
    put(uc,0x545000,0); put(uc,0x545080,0); put(uc,0x5450c0,W-12,200); put(uc,0x5450c4,200); put(uc,0x5450c8,1)
    put(uc,0x507f10,W-1,200)
    invoke(uc,'edge_scroll')
    deep=manifest['zoom_levels'][0]
    assert get(uc,0x545084,2,'i')==(deep[2]+8*deep[0]//W,deep[3])
    put(uc,0x545084,CX,252,fmt='i'); put(uc,0x507f10,W-1,503)
    invoke(uc,'edge_scroll')
    assert get(uc,0x545084,2,'i')==(CX,252),'Overview escaped past map centre at lower/right edge'
    put(uc,0x545084,CX-deep[0],252-deep[1],fmt='i'); put(uc,0x507f10,0,0)
    invoke(uc,'edge_scroll')
    assert get(uc,0x545084,2,'i')==(CX-deep[0],252-deep[1]),'Overview escaped past map centre at upper/left edge'
    results.append(dict(test='non-native edge movement bypasses native edge scroll and moves close camera or deep virtual full-map crop per frame',base=hex(base),passed=True))
    for level,mode in ((native,0),(native+1,1)):
        stock=setup()
        put(stock,0x507ed8,W); put(stock,0x4e2814,0,fmt='H')
        put(stock,0x4e11be,mode,fmt='H'); put(stock,0x545000,level)
        stock.reg_write(UC_X86_REG_ESP,0x3000f000)
        stock.reg_write(UC_X86_REG_ECX,8)
        stock.emu_start(a(0x471063),a(0x471068),count=10000)
        assert stock.reg_read(UC_X86_REG_EIP)==a(0x471068)
        assert stock.reg_read(UC_X86_REG_ESP)==0x3000f000
        assert stock.reg_read(UC_X86_REG_ECX)==8
    results.append(dict(test='normal 100% and room-building edge scroll both preserve the stock scroll-flag path and stack',base=hex(base),passed=True))
    if 'menu_install' in manifest['zoom_hooks']:
        uc = setup()
        put(uc,0x4daf84,0x20010000)
        uc.mem_write(0x20010000,b'\0'*1024)
        uc.mem_write(0x20010000+100,struct.pack('<I',0x20012000))
        invoke(uc,'menu_install')
        expected_items=13 if manifest.get('display_menu_scaling') and not manifest.get('display_menu_selector') else (14 if manifest.get('display_menu_scaling') else (11 if manifest.get('display_menu_direct_profiles') else 5))
        assert get(uc,0x4c5537,fmt='B')==(expected_items,)
        assert get(uc,0x4c557c,3,'B')==(1,1,25)
        menu_text_table=0x545980 if manifest.get('display_menu_scaling') else 0x545900
        assert get(uc,0x4daf84)==(a(menu_text_table),)
        assert struct.unpack('<I',uc.mem_read(a(menu_text_table)+100,4))==(a(0x545600),)
        assert uc.mem_read(a(0x545600),15)==b'  Default Zoom\0'
        assert get(uc,0x4c558c)==(a(int(manifest['zoom_hooks']['reset_default'],16)),),(get(uc,0x4c558c),hex(a(int(manifest['zoom_hooks']['reset_default'],16))))
        if manifest.get('display_menu_selector'):
            selector_text=129 if manifest.get('display_menu_scaling') else 127
            assert get(uc,0x4c5590,3,'B')==(1,1,selector_text)
            assert get(uc,0x4c55a0)==(a(int(manifest['zoom_hooks']['open_display_selector'],16)),)
        else:
            assert get(uc,0x4c5590,3,'B')==(1,1,119)
        put(uc,0x545000,0); put(uc,0x545008,99); put(uc,0x545084,123,456)
        invoke(uc,'reset_default')
        assert get(uc,0x545000)==(native,) and get(uc,0x545008)==(0,)
        assert get(uc,0x545080,3,'i')==(1,0,0)
        results.append(dict(test='Display > Default Zoom item installs with safe separator restoration state and its callback resets native view',base=hex(base),passed=True))
    for label,level,mousemode,dm,w in (('native',native,0,0,W),('placement',2,1,0,W),
                                     ('fax',2,0,9,W),('low-res',2,0,2,320)):
        uc = setup()
        for va in (0x47ba30,0x43b8d0,0x47bd40):
            uc.mem_write(a(va),b'\xc3')
        put(uc,0x4e543c,13)
        put(uc,0x4e2814,dm,fmt='H')
        put(uc,0x4e11be,mousemode,fmt='H')
        put(uc,0x507ed8,w,504,W,504)
        put(uc,0x507ec4,0x20000000)
        put(uc,0x545000,level)
        put(uc,0x54500c,2)
        put(uc,0x507f08,*mouse,fmt='i')
        uc.mem_write(0x20000000,b'\x37'*1024)
        invoke(uc,'begin')
        assert get(uc,0x545004)==(0,) and get(uc,0x54500c)==(0,),label
        assert get(uc,0x507f08,6,'i')==mouse,label
        invoke(uc,'compose')
        invoke(uc,'map_cursor')
        assert bytes(uc.mem_read(0x20000000,1024))==b'\x37'*1024,label
        assert get(uc,0x545000)==(level,),'Stored zoom preference lost'
    results.append(dict(test='native/placement/fax/low-res passthrough leaves pixels and pointer untouched while retaining selected zoom',base=hex(base),passed=True))
    for level,(cw,ch,sx,sy) in enumerate(manifest['zoom_levels']):
        if cw<=width:
            continue
        uc = setup()
        for va in (0x47ba30,0x43b8d0,0x47bd40,0x409b50,0x47be80):
            uc.mem_write(a(va),b'\xc3')
        put(uc,0x4e543c,13)
        put(uc,0x507ed8,width,height,pitch,height)
        put(uc,0x507ec4,0x20000000)
        put(uc,0x545000,level)
        put(uc,0x507f08,*mouse,fmt='i')
        put(uc,0x4e5202,1,fmt='B')
        camera = (123,-456) if level else (0,2048)
        put(uc,0x4e4f1c,123,fmt='i')
        put(uc,0x4e4f28,-456,fmt='i')
        uc.mem_write(0x20000000,b'\xa5'*0x200000)
        uc.mem_write(a(0x548000)+width*height,b'\x5a'*32)
        mapped = tuple((sx+v*cw//width) if i%2==0 else (sy+v*ch//height) for i,v in enumerate(mouse))
        n = (cw+width-1)//width
        calls = []
        rows = [bytes((x+p)%251 for x in range(width)) for p in range(251)]
        def render(emu,address,size,_):
            if address==a(0x47be80):
                put(emu,0x4e4f1c,0,fmt='i'); put(emu,0x4e4f28,2048,fmt='i')
                return
            tx,ty = len(calls)%n,len(calls)//n
            dx,dy = sx+tx*width,sy+ty*height
            cx,cy = camera[0]+dx,camera[1]+dy
            assert get(emu,0x4e4f1c,fmt='i')==(cx,)
            assert get(emu,0x4e4f28,fmt='i')==(cy,)
            local = tuple(v-(dy if i%2 else dx) for i,v in enumerate(mapped))
            assert get(emu,0x507f08,6,'i')==local
            assert get(emu,0x4de58c,fmt='H')==(0,)
            for y in range(height):
                emu.mem_write(0x20000000+y*pitch,rows[(cx-width//2+3*(cy+y-height//2))%251])
            put(emu,0x4de58c,len(calls)+1,fmt='H')
            put(emu,0x4de5ba,len(calls)+2,fmt='H')
            put(emu,0x4de5bc,1,fmt='B')
            calls.append((tx,ty))
        for va in (0x409b50,0x47be80):
            uc.hook_add(UC_HOOK_CODE,render,begin=a(va),end=a(va))
        invoke(uc,'begin')
        invoke(uc,'tiled_render')
        assert len(calls)==n*n
        assert get(uc,0x507f08,6,'i')==mapped
        for va,value in ((0x4e4f1c,camera[0]),(0x4e4f28,camera[1]),(0x4e4f34,camera[0]),(0x4e4f40,camera[1])):
            assert get(uc,va,fmt='i')==(value,)
        hover = (mouse[3]*ch//height//height)*n + mouse[2]*cw//width//width + 1
        assert get(uc,0x4de58c,fmt='H')==(hover,)
        assert get(uc,0x4de5ba,fmt='H')==(hover+1,)
        invoke(uc,'compose')
        assert get(uc,0x507f08,6,'i')==mouse
        for y in range(height):
            expected = bytes((camera[0]+sx+x*cw//width-width//2+3*(camera[1]+sy+y*ch//height-height//2))%251 for x in range(width))
            actual=bytes(uc.mem_read(0x20000000+y*pitch,width))
            assert actual==expected,(base,level,y)
            assert bytes(uc.mem_read(0x20000000+y*pitch+width,pitch-width))==b'\xa5'*(pitch-width)
        assert bytes(uc.mem_read(0x20000000+height*pitch,32))==b'\xa5'*32
        assert bytes(uc.mem_read(a(0x548000)+width*height,32))==b'\x5a'*32
        results.append(dict(test='tiled world pixel-exact mosaic, camera restoration, hover retention, mouse restoration and guards',base=hex(base),level=level,tiles=len(calls),passed=True))
        # A skipped native world draw must not run the crop scaler on a negative offset.
        put(uc,0x507f08,*mouse,fmt='i')
        invoke(uc,'begin')
        before=bytes(uc.mem_read(0x20000000,pitch*height))
        invoke(uc,'compose')
        assert bytes(uc.mem_read(0x20000000,pitch*height))==before
        assert get(uc,0x507f08,6,'i')==mouse
path = WORK/'evidence'/f'{name}-zoom-verification.json'
path.write_text(json.dumps(results,indent=2))
print(json.dumps(results,indent=2))
