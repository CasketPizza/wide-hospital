"""Build the second experimental revision, preserving the v1 research copy."""
import json
import re
import shutil
import struct
import sys
from pathlib import Path
from keystone import Ks, KS_ARCH_X86, KS_MODE_32
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
import pefile
from experiment import ROOT, WORK, prepare, sha

def build(name, modal=False, rebuild=False, revision3=False, revision4=False, revision5=False, revision6=False, screen_width=1792):
    revision5 = revision5 or revision6
    revision4 = revision4 or revision5
    revision3 = revision3 or revision4
    run = WORK/'runs'/name
    if not rebuild:
        prepare(name,screen_width,504,ui=True,absolute_mouse=False,refresh=True,backgrounds=True,scan_buffers=True)
        shutil.copy2(run/'Hospital.exe',run/'revision2-base.exe')
        shutil.copy2(run/'experiment.json',run/'revision2-base.json')
    else:
        current = json.loads((run/'experiment.json').read_text())
        assert sha((run/'Hospital.exe').read_bytes()) == current['output_sha256'],'Refusing to overwrite externally modified experiment'
    data = bytearray((run/'revision2-base.exe').read_bytes())
    manifest = json.loads((run/'revision2-base.json').read_text())
    assert sha(data)==manifest['output_sha256']
    changes = []
    def raw(va):
        if va >= 0x543000:
            return va-0x543000+0x106600
        if va >= 0x4ab000:
            return va-0x400000-0x1600
        return va-0x400000-0xc00
    def edit(va,before,after,purpose):
        at = raw(va)
        assert bytes(data[at:at+len(before)]) == before,(hex(va),purpose)
        assert len(before) == len(after)
        data[at:at+len(before)] = after
        changes.append(dict(va=hex(va),offset=hex(at),before=before.hex(),after=after.hex(),purpose=purpose))
    def integer(va,old,new,size=4,purpose=''):
        edit(va,old.to_bytes(size,'little',signed=True),new.to_bytes(size,'little',signed=True),purpose)
    def branch(va,target,before,kind='jmp'):
        code = (b'\xe9' if kind=='jmp' else b'\xe8')+struct.pack('<i',target-va-5)
        edit(va,before,code+b'\x90'*(len(before)-5),f'{kind} revision2 hook {hex(target)}')
    # Split relative-input conversion from the shared immediate-cursor-drawing flag.
    # Flag 0 disables screen_place/screen_remove, as well as relative mouse input.
    branch(0x492da3,0x492e6c,bytes.fromhex('833d507f4d00000f84bc000000'))
    if revision3:
        # The tiled presenter truncates height/32 and omits rows 480..503.
        # Tail-call the original complete presenter, including its cursor handling.
        branch(0x424ed0,0x490d00,bytes.fromhex('e8fb9c0600'))
        # Start legacy screens at their actual artwork size, before synchronous
        # opening animations run. The frame hook expands gameplay on entry.
        edit(0x4d7ae6,struct.pack('<HH',screen_width,504),struct.pack('<HH',640,480),
             'Native startup canvas before menu animation playback')

    # Reserve more code space in the existing appended section. No original section moves.
    assert len(data) == 0x107600
    data.extend(b'\0'*0x1000)
    for at,old,new in ((0x2b8+8,0x1000,0x2000),(0x2b8+16,0x1000,0x2000),(0xd0,0x144000,0x145000)):
        assert struct.unpack_from('<I',data,at)[0] == old
        struct.pack_into('<I',data,at,new)
        changes.append(dict(offset=hex(at),before=struct.pack('<I',old).hex(),after=struct.pack('<I',new).hex(),purpose='Extend existing revision section for position-independent hooks'))

    cursor = 0x544000
    def hook(text):
        nonlocal cursor
        address = cursor
        ks = Ks(KS_ARCH_X86,KS_MODE_32)
        prefix = 'pushfd; pushad; call _pic; _pic: pop ebx; sub ebx, 0x12345678; '
        program = prefix+text
        code = bytes(ks.asm(program,address)[0])
        instructions = list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(code,address))
        call = next(i for i in instructions if i.mnemonic=='call')
        program = program.replace('0x12345678',hex(call.address+call.size-0x400000))
        code = bytes(ks.asm(program,address)[0])
        edit(address,b'\0'*len(code),code,'Position-independent revision2 hook')
        (run/f'hook-{address:x}.asm').write_text(program.replace('; ','\n'))
        cursor = (address+len(code)+15)//16*16
        assert cursor < 0x545000
        return address

    # Centre panel sprites and their existing hit rectangles together.
    panel_shift=(screen_width-640)//2
    panel = hook(f'''
        cmp byte ptr [esp+0x3c],13; jne finish;
        cmp byte ptr [ebx+0xe1204],0; jne rat;
        lea esi,[ebx+0xc4868]; call shift_list;
        lea esi,[ebx+0xc4a48]; call shift_list; jmp finish;
        rat: lea esi,[ebx+0xc4c28]; call shift_list;
        finish: mov byte ptr [ebx+0xdefa0],1;
        popad; popfd; jmp 0x43bcd5;
        shift_list: cmp byte ptr [esi+8],0; je list_done;
        add word ptr [esi],{panel_shift}; add word ptr [esi+4],{panel_shift};
        add esi,14; jmp shift_list;
        list_done: ret;
    ''')
    branch(0x43bcce,panel,bytes.fromhex('c605a0ef4d0001'))
    for index in (21,22,76):
        va = 0x4acbe0+index*16
        old = struct.unpack_from('<i',data,raw(va))[0]
        integer(va,old,old+panel_shift,purpose='Centre panel text clipping rectangle X')
    if revision5:
        va = 0x4acbe0+36*16
        old = struct.unpack_from('<i',data,raw(va))[0]
        integer(va,old,old+panel_shift,purpose='Centre yes/no requester text window with its frame')
        va = 0x4ad1d0+149*8
        old = struct.unpack_from('<i',data,raw(va))[0]
        integer(va,old,old+panel_shift,purpose='Anchor notification drawing and hit tests to centred panel; retain relative slide coordinates')
    for index in (72,74,75,76,132,133,134,144,145,146,158):
        va = 0x4ad1d0+index*8
        old = struct.unpack_from('<i',data,raw(va))[0]
        integer(va,old,old+panel_shift,purpose='Centre panel/watch/advisor absolute X coordinate')
    # The advisor uses absolute speech-bubble Y coordinates in addition to panel_top.
    for index in (144,145,146,147,150,151,152,158):
        va = 0x4ad1d0+index*8+4
        old = struct.unpack_from('<i',data,raw(va))[0]
        integer(va,old,old+24,purpose='Bottom-anchor advisor speech bubble')
    for index in range(16):
        for delta in (0,4):
            # This is the supported binary's panel-help table at file 0xac3d0.
            va = 0x4ad9d0+index*16+delta
            old = struct.unpack_from('<h',data,raw(va))[0]
            integer(va,old,old+panel_shift,size=2,purpose='Centre panel/watch help hit rectangle X')
    # Preserve draggable requester behavior, but place its original 640-wide
    # arrangement in the middle of the wide view rather than against its left edge.
    for index in range(14):
        va = 0x4bde78+index*34
        old = struct.unpack_from('<h',data,raw(va))[0]
        integer(va,old,old+panel_shift,size=2,purpose='Centre initial requester-window arrangement without disabling dragging')

    # Let the world renderer draw beside the centred panel, down to the true bottom.
    for va in (0x428609,0x439c9c):
        edit(va,bytes.fromhex('662d3000'),bytes.fromhex('662d0000'),'World viewport includes rows beside bottom HUD')
    integer(0x41a61f,432,504,size=2,purpose='Initial world viewport includes full height')
    if revision4:
        integer(0x43dcd1,177,177+panel_shift,purpose='Move hard-coded popup clearing rectangle into centred HUD')
        integer(0x43e248,177,177+panel_shift,purpose='Move matching popup shutter drawing origin into centred HUD')
    # process_mouse: only route the centred panel rectangle to panel handling.
    panel_input = hook(f'''
        cmp dword ptr [ebx+0x107f10],{panel_shift}; jl world;
        cmp dword ptr [ebx+0x107f10],{panel_shift+640}; jge world;
        popad; popfd; call 0x43bcf0; jmp 0x471131;
        world: popad; popfd; jmp 0x471157;
    ''')
    branch(0x47112c,panel_input,bytes.fromhex('e8bfabfcff'))
    if revision5:
        # Sprite reloads can reset either icon list independently. Normalize the
        # chosen list before both drawing and hit testing, rather than adding an
        # offset repeatedly or relying only on initial layout setup.
        panel_choose = hook(f'''
            cmp dword ptr [ebx+0xe543c],13; jne chosen;
            cmp dword ptr [ebx+0x107ed8],{screen_width}; jne chosen;
            mov esi,dword ptr [ebx+0xdf000];
            movsx edx,word ptr [esi]; mov ecx,{panel_shift}; sub ecx,edx;
            normalize: cmp byte ptr [esi+8],0; je chosen;
            add word ptr [esi],cx; add word ptr [esi+4],cx;
            add esi,14; jmp normalize;
            chosen: mov eax,dword ptr [ebx+0xdf000];
            mov dword ptr [esp+28],eax;
            popad; popfd; jmp 0x43bb4d;
        ''')
        branch(0x43bb48,panel_choose,bytes.fromhex('a100f04d00'))
    if revision6:
        # Pause and timed status messages rebuild the normal list after choose.
        # Supply the centred initial X accumulator to that original layout loop.
        status_panel = hook(f'''
            lea eax,[ebx+0xc4a48]; mov dword ptr [ebx+0xdf000],eax;
            cmp dword ptr [ebx+0xe543c],13; jne status_ready;
            cmp dword ptr [ebx+0x107ed8],{screen_width}; jne status_ready;
            mov dword ptr [esp+20],{panel_shift};
            status_ready: popad; popfd; jmp 0x43ed48;
        ''')
        branch(0x43ed3e,status_panel,bytes.fromhex('c70500f04d00484a4c00'))
        # The original info panel ends at the 640-pixel screen edge. Wide
        # canvases made its text window and wrapping calculation continue into
        # the world beside the centred panel. Use the panel sprite's actual x2
        # edge instead of the physical screen width.
        info_panel_window = hook('''
            mov eax,dword ptr [ebx+0xdf000];
            movsx edx,word ptr [eax+0x66]; movsx eax,word ptr [eax+0x62]; sub edx,eax;
            mov dword ptr [esp+48],edx;
            popad; popfd; jmp 0x48c470;
        ''')
        for va in (0x43d11b,0x43d4ca,0x43d8b3,0x43da26,0x43db39,0x43dc19,0x43ee38):
            branch(va,info_panel_window,bytes(data[raw(va):raw(va)+5]),kind='call')
        info_panel_wrap = hook('''
            movsx ecx,word ptr [edx+0x66]; movsx edx,word ptr [edx+0x62];
            sub ecx,edx; sub ecx,eax; mov dword ptr [esp+24],ecx;
            popad; popfd; jmp 0x43f1a2;
        ''')
        branch(0x43f194,info_panel_wrap,bytes(data[raw(0x43f194):raw(0x43f1a2)]),kind='jmp')
        # Windows Pause/Break has a distinct virtual key despite its unusual
        # scan sequence. Feed it through the existing P-key event path, leaving
        # game/network pause handling unchanged and avoiding Num Lock aliasing.
        pause_key = hook('''
            cmp dword ptr [ebp+0x10],0x13; jne key_ready;
            movzx eax,word ptr [ebx+0xe2814];
            test eax,eax; je alias_pause;
            cmp eax,11; jne key_ready;
            alias_pause: mov eax,dword ptr [esp+48];
            and eax,0xfe00ffff; or eax,0x190000;
            mov dword ptr [esp+48],eax;
            key_ready: popad; popfd; jmp 0x493140;
        ''')
        branch(0x49619c,pause_key,bytes.fromhex('e89fcfffff'),kind='call')

    if modal:
        # Preserve genuine world width; legacy full-screen modes get a real 640x480
        # surface that cnc-ddraw centres with aspect preservation. Mouse scaling then
        # follows the actual active mode, not a hand-shifted set of click targets.
        mode_program = f'''
            cmp dword ptr [ebx+0xe5438],13; jne lock;
            movzx eax,word ptr [ebx+0xe2814];
            cmp eax,13; je lock;
            xor esi,esi; mov edi,640; mov ebp,480;
            test eax,eax; je wide;
            cmp eax,11; jne selected;
            wide: mov esi,1; mov edi,{screen_width}; mov ebp,504;
            mov byte ptr [ebx+0xdcab4],1;
            selected: cmp dword ptr [ebx+0x107ed8],edi; je after_switch;
            mov word ptr [ebx+0xd7ae6],di;
            mov word ptr [ebx+0xd7ae8],bp;
            push 0; push 1; push dword ptr [ebx+0xdc6c0]; push ebp; push edi; push 13;
            call 0x490900; add esp,24;
            mov byte ptr [ebx+0xde558],1;
            mov byte ptr [ebx+0xdcab4],1;
            after_switch: test esi,esi; jz lock;
            cmp dword ptr [ebx+0xe4f60],{screen_width}; jne expand_world;
            cmp dword ptr [ebx+0xe4f6c],504; je lock;
            expand_world:
            mov eax,dword ptr [ebx+0xe4f60]; sub eax,{screen_width}; sar eax,1;
            add dword ptr [ebx+0xe4f18],eax;
            mov eax,dword ptr [ebx+0xe4f6c]; sub eax,504; sar eax,1;
            add dword ptr [ebx+0xe4f24],eax;
            mov dword ptr [ebx+0xe4f60],{screen_width};
            mov dword ptr [ebx+0xe4f6c],504;
            mov dword ptr [ebx+0xe4fa8],{screen_width//2};
            mov dword ptr [ebx+0xe4fb4],252;
            mov word ptr [ebx+0xe42c4],504;
            mov byte ptr [ebx+0xde558],1;
            push 13; call 0x43bb80; add esp,4;
            lock: popad; popfd; jmp 0x490be0;
        '''
        if revision3:
            mode_program = mode_program.replace(
                'push 0; push 1; push dword ptr [ebx+0xdc6c0]; push ebp; push edi; push 13;',
                'mov eax,dword ptr [ebx+0xde538]; test eax,eax; jnz palette_ready; '
                'mov eax,dword ptr [ebx+0xdc6c0]; palette_ready: '
                'push 0; push 1; push eax; push ebp; push edi; push 13;')
        if revision4:
            mode_program = mode_program.replace(
                'cmp dword ptr [ebx+0xe5438],13; jne lock;',
                'cmp dword ptr [ebx+0xd8100],0; jne lock; '
                'cmp byte ptr [ebx+0xdefd8],0; jne lock; '
                'cmp dword ptr [ebx+0xe5438],13; jne lock;')
            mode_program = mode_program.replace(
                'after_switch: test esi,esi; jz lock;',
                'test esi,esi; jz after_switch; '
                'cmp byte ptr [ebx+0xdedf2],2; jne after_switch; '
                'cmp byte ptr [ebx+0xde5e1],0; je after_switch; '
                'movsx ecx,word ptr [ebx+0xdede5]; '
                'movsx edx,word ptr [ebx+0xdede7]; '
                f'mov eax,{screen_width}; sub eax,ecx; sar eax,1; '
                'mov word ptr [ebx+0xdede1],ax; '
                'mov edi,eax; mov eax,504; sub eax,edx; sar eax,1; '
                'mov word ptr [ebx+0xdede3],ax; '
                'push edx; push ecx; push eax; push edi; '
                'call 0x48e5c0; add esp,16; '
                'after_switch: test esi,esi; jz lock;')
        mode = hook(mode_program)
        branch(0x42bc61,mode,bytes.fromhex('e87a4f0600'),kind='call')
        if revision5:
            # Full-screen UIs return synchronously through draw_it, before the
            # next main-loop pre-lock. Restore the wide canvas before that first
            # world draw/present, not one frame afterwards.
            world_entry = hook(f'''
                cmp dword ptr [ebx+0xe5438],13; jne draw;
                cmp dword ptr [ebx+0xd8100],0; jne draw;
                cmp byte ptr [ebx+0xdefd8],0; jne draw;
                movzx eax,word ptr [ebx+0xe2814];
                test eax,eax; je world;
                cmp eax,11; jne draw;
                world: cmp dword ptr [ebx+0x107ed8],{screen_width}; je draw;
                xor esi,esi;
                cmp dword ptr [ebx+0x107ec4],0; je unlocked;
                mov esi,1; call 0x490c50;
                unlocked: call {hex(mode)};
                test esi,esi; jnz draw;
                call 0x490c50;
                draw: movzx eax,word ptr [ebx+0xe42c4];
                mov dword ptr [esp+28],eax;
                popad; popfd; push ebx; jmp 0x409a39;
            ''')
            branch(0x409a30,world_entry,bytes.fromhex('5333c066a1c4424e00'))

    # Original absolute operands removed by JMP hooks must no longer be rebased.
    pe = pefile.PE(data=bytes(data))
    for block in pe.DIRECTORY_ENTRY_BASERELOC:
        for entry in block.entries:
            va = entry.rva+0x400000
            overwritten = [(0x492da3,0x492db0),(0x43bcce,0x43bcd5)]
            if revision5:
                overwritten += [(0x43bb48,0x43bb4d),(0x409a30,0x409a39)]
            if revision6:
                overwritten += [(0x43ed3e,0x43ed48),(0x43f194,0x43f1a2)]
            if entry.type==3 and any(lo<=va<hi for lo,hi in overwritten):
                at = entry.struct.get_file_offset()
                before = bytes(data[at:at+2])
                after = struct.pack('<H',entry.struct.Data&0xfff)
                data[at:at+2] = after
                changes.append(dict(offset=hex(at),before=before.hex(),after=after.hex(),purpose='Remove obsolete base relocation for overwritten absolute operand'))
    (run/'Hospital.exe').write_bytes(data)
    manifest.update(status='REVISION2_UNVALIDATED',output_sha256=sha(data),revision2_changes=changes,modal_mode_switch=modal)
    if revision3:
        manifest.update(status='REVISION3_UNVALIDATED',revision=3,
                        full_frame_presentation=True,native_startup_canvas=True,
                        preserve_current_palette=True)
    if revision4:
        manifest.update(status='REVISION4_UNVALIDATED',revision=4,
                        respect_lowres_emulation=True,recenter_active_help=True,
                        centered_popup_clear=True)
    if revision5:
        manifest.update(status='REVISION5_UNVALIDATED',revision=5,
                        normalize_selected_panel=True,center_notifications=True,
                        center_confirmation_text=True,synchronous_world_canvas=True)
    if revision6:
        manifest.update(status='REVISION6_UNVALIDATED',revision=6,
                         center_pause_status_layout=True,pause_break_alias=True,
                         mouse_wheel_zoom=False,menu_height_fix=False,
                         info_panel_window_hook=hex(info_panel_window),info_panel_wrap_hook=hex(info_panel_wrap))
    (run/'experiment.json').write_text(json.dumps(manifest,indent=2))
    # Preserve the user's v1 settings and saves in the new copy.
    previous = WORK/'runs'/'candidate32-v1'
    if revision5 and (WORK/'runs'/'candidate32-v4').exists():
        previous = WORK/'runs'/'candidate32-v4'
    if revision6 and (WORK/'runs'/'candidate32-v5').exists():
        previous = WORK/'runs'/'candidate32-v5'
    if not rebuild:
        shutil.copytree(previous/'SAVE',run/'SAVE',dirs_exist_ok=True)
    ini = (previous/'ddraw.ini').read_text()
    for key,value in dict(devmode='false',vsync='false',savesettings='0',maintas='true',width=str(screen_width),height='504',inject_resolution=f'{screen_width}x504').items():
        ini = re.sub(rf'^{key}=.*$',f'{key}={value}',ini,flags=re.M)
    (run/'ddraw.ini').write_text(ini)
    print(json.dumps(dict(path=str(run),sha256=sha(data),revision2_edits=len(changes)),indent=2))

if __name__ == '__main__':
    build(sys.argv[1],modal='--modal' in sys.argv,rebuild='--rebuild' in sys.argv,
           revision3='--revision3' in sys.argv,revision4='--revision4' in sys.argv,
           revision5='--revision5' in sys.argv,revision6='--revision6' in sys.argv,
           screen_width=int(next((x.split('=',1)[1] for x in sys.argv if x.startswith('--width=')),'1792')))
