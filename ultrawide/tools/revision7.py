"""World-only zoom on v6; optional v8 bounded tiles extend to 10%-1400%.

Does not resize DirectDraw or stretch the HUD. Construction/placement
temporarily uses native scale pending overlay work.
"""
import json
import re
import shutil
import struct
import sys
from pathlib import Path
from revision2 import build as build_base, Ks, KS_ARCH_X86, KS_MODE_32, Cs, CS_ARCH_X86, CS_MODE_32, pefile
from experiment import WORK, sha

STATE = 0x545000
CODE = 0x546000
SCRATCH = 0x548000
END = 0x625000
RGB_TABLE = 0x155000
# The extended 26-entry table must not overlap the tiled-render state at +0x200.
TABLE = 0x545700
LEVELS = ((1792,504,0,0),(1568,441,112,31),(1344,378,224,63),(896,252,448,126))
# Deep overview steps use integer native-view tiles. Near and above native each
# wheel detent is deliberately much smaller than the original v8 range.
WIDE_LEVELS = ((17920,5040,-8064,-2268),(14336,4032,-6272,-1764),
               (10752,3024,-4480,-1260),(8960,2520,-3584,-1008),
               (7168,2016,-2688,-756),(5376,1512,-1792,-504),
               (3584,1008,-896,-252),
               (1792,504,0,0),(1629,458,81,23),(1493,420,149,42),
               (1347,379,222,62),(1195,336,298,84),(1024,288,384,108),
               (896,252,448,126),(796,224,498,140),(717,202,537,151),
               (597,168,597,168),(512,144,640,180),(448,126,672,189),
               (358,101,717,201),(299,84,746,210),(256,72,768,216),
               (224,63,784,220),(179,50,806,227),(149,42,821,231),
                (128,36,832,234))
# Matched 32:9 source extents allow fractional native-view tiles below 100%.
OUT_PERCENT = (10,11,12.5,14,16,18,20,22.5,25,28,32,36,40,45,50,56,63,71,80,90)
WIDE_LEVELS = tuple((32*k,9*k,(1792-32*k)//2,(504-9*k)//2)
                    for k in (round(5600/p) for p in OUT_PERCENT)) + WIDE_LEVELS[7:]

def build(name,resume=False,wide_range=False,colour_filter=False,adaptive_aspect=False,screen_width=1792):
    if not resume:
        build_base(name,modal=True,revision6=True,screen_width=screen_width)
    run = WORK/'runs'/name
    path = run/'Hospital.exe'
    if not resume:
        shutil.copy2(path,run/'revision7-base.exe')
        shutil.copy2(run/'experiment.json',run/'revision7-base.json')
    current = json.loads((run/'experiment.json').read_text())
    assert sha(path.read_bytes())==current['output_sha256'],'Refusing externally modified executable'
    data = bytearray((run/'revision7-base.exe').read_bytes())
    manifest = json.loads((run/'revision7-base.json').read_text())
    assert sha(data)==manifest['output_sha256']
    pe = pefile.PE(data=bytes(data))
    section = pe.sections[-1]
    assert section.VirtualAddress==0x143000 and section.SizeOfRawData==0x2000
    newsize = END-0x543000
    data.extend(b'\0'*(newsize-section.SizeOfRawData))
    changes = []
    if screen_width==1792:
        levels = WIDE_LEVELS if wide_range else LEVELS
    elif wide_range:
        out=tuple((round(screen_width*100/p),round(504*100/p),
                   (screen_width-round(screen_width*100/p))//2,(504-round(504*100/p))//2)
                  for p in OUT_PERCENT)
        close=tuple((round(screen_width*w/1792),h,
                     (screen_width-round(screen_width*w/1792))//2,(504-h)//2)
                    for w,h,_,_ in WIDE_LEVELS[len(OUT_PERCENT):])
        levels=out+close
    else:
        levels=tuple((round(screen_width*w/1792),h,
                      (screen_width-round(screen_width*w/1792))//2,(504-h)//2)
                     for w,h,_,_ in LEVELS)
    native_index = len(OUT_PERCENT) if wide_range else 0
    maximum_index = len(levels)-1
    def edit_offset(at,before,after,purpose):
        assert bytes(data[at:at+len(before)])==before,(hex(at),purpose)
        assert len(before)==len(after)
        data[at:at+len(after)] = after
        changes.append(dict(offset=hex(at),before=before.hex(),after=after.hex(),purpose=purpose))
    for field in ('Misc_VirtualSize','SizeOfRawData'):
        at = section.get_field_absolute_offset(field)
        edit_offset(at,struct.pack('<I',getattr(section,field)),struct.pack('<I',newsize),'Reserve zoom state/code/scratch without moving original sections')
    at = pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage')
    edit_offset(at,struct.pack('<I',pe.OPTIONAL_HEADER.SizeOfImage),struct.pack('<I',END-0x400000),'Extend mapped image for bounded zoom scratch')
    def raw(va):
        return section.PointerToRawData+va-0x543000 if va>=0x543000 else pe.get_offset_from_rva(va-0x400000)
    def edit(va,before,after,purpose):
        edit_offset(raw(va),before,after,purpose)
        changes[-1]['va'] = hex(va)
    cursor = CODE
    def hook(label,text):
        nonlocal cursor
        address = cursor
        if screen_width!=1792:
            replacements={1792:screen_width,1791:screen_width-1,1787:screen_width-5,
                          1216:(screen_width-640)//2+640,896:screen_width//2,576:(screen_width-640)//2}
            text=re.sub(r'(?<![0-9])(1792|1791|1787|1216|896|576)(?![0-9])',
                        lambda m:str(replacements[int(m.group(1))]),text)
        prefix = 'pushfd; pushad; call pic; pic: pop ebx; sub ebx, 0x12345678; '
        program = prefix+text
        ks = Ks(KS_ARCH_X86,KS_MODE_32)
        code = bytes(ks.asm(program,address)[0])
        call = next(i for i in Cs(CS_ARCH_X86,CS_MODE_32).disasm(code,address) if i.mnemonic=='call')
        program = program.replace('0x12345678',hex(call.address+call.size-0x400000))
        code = bytes(ks.asm(program,address)[0])
        assert address+len(code)<SCRATCH
        edit(address,b'\0'*len(code),code,label)
        (run/f'zoom-{label}.asm').write_text(program.replace('; ','\n'))
        cursor = (address+len(code)+15)//16*16
        return address
    def branch(va,target,before,kind='call'):
        after = (b'\xe8' if kind=='call' else b'\xe9')+struct.pack('<i',target-va-5)
        edit(va,before,after+b'\x90'*(len(before)-5),'Zoom '+kind+' '+hex(target))
    table = b''.join(struct.pack('<4i',*level) for level in levels)
    edit(TABLE,b'\0'*len(table),table,'Centre-crop levels; original square-pixel world aspect retained')
    if wide_range:
        edit(STATE,b'\0'*4,struct.pack('<I',native_index),'Start extended range at native 100 percent')
        if adaptive_aspect:
            edit(STATE+0x430,b'\0'*4,struct.pack('<I',1792),'Start adaptive viewport at full 32:9 width')
            edit(STATE+0x448,b'\0'*4,struct.pack('<I',1),'Enable experimental adaptive viewport')
        edit(STATE+0x600,b'\0'*15,b'  Default Zoom\0','Display-menu reset command text aligned with native items')
        edit(STATE+0x680,b'\0'*26,b'user32.dll\0ClientToScreen\0','Cursor-lock API names for right-drag client-to-screen conversion')
        direct_labels=((0xb90,b'  Original 4:3\0'),(0xba8,b'  Aspect 16:10\0'),
                       (0xbc0,b'  Aspect 16:9\0'),(0xbd8,b'  Aspect 21:9\0'),
                       (0xbf0,b'  Aspect 32:9\0'),(0xc08,b'  Windowed\0'),
                       (0xc20,b'  Fullscreen\0'),(0xc38,b'  Scaling: Nearest\0'),
                       (0xc50,b'  Scaling: Bilinear\0'))
        for offset,label in direct_labels:
            edit(STATE+offset,b'\0'*len(label),label,'Direct in-game display choice label')
        selector_api=b'kernel32.dll\0WinExec\0'
        edit(STATE+0xc80,b'\0'*len(selector_api),selector_api,'Dynamic WinExec names for display restart commands')
        direct_commands=((0xd00,b'cmd.exe /c Restart-Display-After-Exit.cmd --aspect 4:3\0'),
                         (0xd50,b'cmd.exe /c Restart-Display-After-Exit.cmd --aspect 16:10\0'),
                         (0xda0,b'cmd.exe /c Restart-Display-After-Exit.cmd --aspect 16:9\0'),
                         (0xdf0,b'cmd.exe /c Restart-Display-After-Exit.cmd --aspect 21:9\0'),
                         (0xe40,b'cmd.exe /c Restart-Display-After-Exit.cmd --aspect 32:9\0'),
                         (0xe90,b'cmd.exe /c Restart-Display-After-Exit.cmd --display Windowed\0'),
                         (0xee0,b'cmd.exe /c Restart-Display-After-Exit.cmd --display Fullscreen\0'),
                         (0xf30,b'cmd.exe /c Restart-Display-After-Exit.cmd --filter nearest\0'),
                         (0xf80,b'cmd.exe /c Restart-Display-After-Exit.cmd --filter bilinear\0'))
        for offset,command in direct_commands:
            assert len(command)<=0x50,(offset,len(command))
            edit(STATE+offset,b'\0'*len(command),command,'Direct in-game display restart command')

    map_mouse = hook('map-mouse','''
        xor edi,edi;
        coordinate:
        mov eax,dword ptr [ebx+edi*4+0x107f08];
        mov dword ptr [ebx+edi*4+0x145040],eax;
        test edi,1; jnz map_y;
        imul eax,dword ptr [ebx+0x145010]; cdq; mov ecx,1792; idiv ecx;
        add eax,dword ptr [ebx+0x145018]; jmp store;
        map_y: imul eax,dword ptr [ebx+0x145014]; cdq; mov ecx,504; idiv ecx;
        add eax,dword ptr [ebx+0x14501c];
        store: mov dword ptr [ebx+edi*4+0x107f08],eax;
        inc edi; cmp edi,6; jl coordinate;
        popad; popfd; ret;
    ''')
    restore_mouse = hook('restore-mouse','''
        lea esi,[ebx+0x145040]; lea edi,[ebx+0x107f08];
        mov ecx,24; cld; rep movsb;
        popad; popfd; ret;
    ''')
    menu_install = None
    menu_setup = None
    reset_zoom = None
    if wide_range:
        reset_zoom = hook('reset-default-zoom',f'''
            mov dword ptr [ebx+0x145000],{native_index};
            mov dword ptr [ebx+0x145008],0;
            mov dword ptr [ebx+0x145080],1;
            mov dword ptr [ebx+0x145084],0;
            mov dword ptr [ebx+0x145088],0;
            mov dword ptr [ebx+0x145094],0;
            mov byte ptr [ebx+0xde558],1;
            popad; popfd; ret;
        ''')
        def restart_hook(label,command_offset):
            return hook('restart-'+label,f'''
                push -1; push 0x63; call 0x45b1e0; add esp,8; test ax,ax; je done;
                lea eax,[ebx+0x145c80]; push eax; call dword ptr [ebx+0x11c4ec];
                test eax,eax; je request_exit;
                lea edx,[ebx+0x145c8d]; push edx; push eax; call dword ptr [ebx+0x11c518];
                test eax,eax; je request_exit;
                push 0; lea edx,[ebx+{0x145000+command_offset:#x}]; push edx; call eax;
                request_exit: mov word ptr [ebx+0xdcb78],3;
                done: popad; popfd; ret;
            ''')
        direct_restart_hooks=(restart_hook('4x3',0xd00),restart_hook('16x10',0xd50),
                              restart_hook('16x9',0xda0),restart_hook('21x9',0xdf0),
                              restart_hook('32x9',0xe40),restart_hook('windowed',0xe90),
                              restart_hook('fullscreen',0xee0),restart_hook('nearest',0xf30),
                              restart_hook('bilinear',0xf80))
        def install_menu_item(va,text_index,callback):
            rva=va-0x400000
            return f'''
                mov byte ptr [ebx+{rva:#x}],1; mov byte ptr [ebx+{rva+1:#x}],1;
                mov byte ptr [ebx+{rva+2:#x}],{text_index};
                mov dword ptr [ebx+{rva+3:#x}],0; mov dword ptr [ebx+{rva+7:#x}],0;
                mov dword ptr [ebx+{rva+11:#x}],0; mov byte ptr [ebx+{rva+15:#x}],0;
                lea edx,[ebx+{callback-0x400000:#x}]; mov dword ptr [ebx+{rva+16:#x}],edx;
            '''
        direct_items=''.join(install_menu_item(0x4c5590+i*20,119+i,callback)
                             for i,callback in enumerate(direct_restart_hooks))
        label_pointer_installs=''.join(
            f'lea edx,[ebx+{0x145000+offset:#x}]; mov dword ptr [ebx+{0x145980+(119+i)*4:#x}],edx;'
            for i,(offset,_label) in enumerate(direct_labels))
        menu_install = hook('install-display-reset',f'''
            mov eax,dword ptr [ebx+0xdaf84]; test eax,eax; je done;
            lea ecx,[ebx+0x145980]; cmp eax,ecx; je table_ready;
            mov edx,dword ptr [eax+100]; mov dword ptr [ebx+0x1455a0],edx;
            mov esi,eax; mov edi,ecx; mov ecx,476; cld; rep movsb;
            {label_pointer_installs}
            lea eax,[ebx+0x145980]; mov dword ptr [ebx+0xdaf84],eax;
            table_ready: lea edx,[ebx+0x145600]; mov dword ptr [eax+100],edx;
            mov byte ptr [ebx+0xc557c],1;
            mov byte ptr [ebx+0xc557d],1;
            mov byte ptr [ebx+0xc557e],25;
            mov dword ptr [ebx+0xc557f],0;
            mov dword ptr [ebx+0xc5583],0;
            mov dword ptr [ebx+0xc5587],0;
            mov byte ptr [ebx+0xc558b],0;
            lea edx,[ebx+{reset_zoom-0x400000:#x}]; mov dword ptr [ebx+0xc558c],edx;
            {direct_items}
            mov byte ptr [ebx+0xc5537],13;
            mov word ptr [ebx+0xc553b],21;
            done: popad; popfd; ret;
        ''')
        menu_setup = hook('restore-menu-separator',f'''
            mov eax,dword ptr [ebx+0xdaf84]; test eax,eax; je original;
            mov edx,dword ptr [ebx+0x1455a0]; test edx,edx; je original;
            mov dword ptr [eax+100],edx;
            original: popad; popfd; call 0x426a10; ret;
        ''')
        startup_direct_load = hook('startup-direct-load-slot99',f'''
            cmp byte ptr [ebx+0xde16a],0x63; jne start_game;
            mov byte ptr [ebx+0xc05b8],0;
            start_game: popad; popfd; call 0x403480; ret;
        ''')
        empty_load_guard = hook('empty-load-menu-guard',f'''
            xor edi,edi;
            check_slot: push edi; call 0x45b0d0; add esp,4; test ax,ax; jne has_save;
            inc edi; cmp edi,30; jl check_slot;
            mov byte ptr [ebx+0xde05a],4;
            push -1; push -1; push 8; push 10; call 0x42d0b0; add esp,16;
            popad; popfd;
            pop ebp; pop edi; pop esi; pop ebx; add esp,0x88; ret;
            has_save: popad; popfd;
            xor ebx,ebx; push ebx; call 0x48e640; jmp 0x418cd4;
        ''')
    edge_scroll = None
    if wide_range:
        edge_scroll = hook('edge-scroll',f'''
            cmp dword ptr [ebx+0xe543c],13; jne done;
            cmp word ptr [ebx+0xe2814],0; jne done;
            cmp dword ptr [ebx+0x145094],0; jne done;
            cmp word ptr [ebx+0xe11be],0; jne done;
            cmp dword ptr [ebx+0x107ed8],1792; jne done;
            cmp dword ptr [ebx+0x145080],0; jne crop_ready;
            mov eax,dword ptr [ebx+0x145000]; shl eax,4;
            mov edx,dword ptr [ebx+eax+0x145708]; mov dword ptr [ebx+0x145084],edx;
            mov edx,dword ptr [ebx+eax+0x14570c]; mov dword ptr [ebx+0x145088],edx;
            mov dword ptr [ebx+0x145080],1;
            crop_ready:
            xor edx,edx; mov eax,dword ptr [ebx+0x107f10];
            cmp eax,4; jg check_right; mov edx,-8; jmp edge_x;
            check_right: cmp eax,1787; jl edge_x; mov edx,8;
            edge_x: test edx,edx; jz edge_y;
            mov eax,dword ptr [ebx+0x145000]; shl eax,4; mov ecx,dword ptr [ebx+eax+0x145700];
            mov eax,edx; imul eax,ecx; add eax,dword ptr [ebx+0x1450d0]; cdq; mov edi,1792; idiv edi;
            mov dword ptr [ebx+0x1450d0],edx;
            cmp ecx,1792; jg virtual_x;
            movzx edi,byte ptr [ebx+0xe5202]; shl edi,2;
            add dword ptr [ebx+edi+0xe4f18],eax; add dword ptr [ebx+edi+0xe4f30],eax; jmp edge_y;
            virtual_x: add dword ptr [ebx+0x145084],eax;
            mov edx,dword ptr [ebx+0x145084]; mov eax,896; sub eax,ecx;
            cmp edx,eax; jge virtual_x_upper; mov edx,eax;
            virtual_x_upper: cmp edx,896; jle virtual_x_store; mov edx,896;
            virtual_x_store: mov dword ptr [ebx+0x145084],edx;
            edge_y: xor edx,edx; mov eax,dword ptr [ebx+0x107f14];
            cmp eax,4; jg check_bottom; mov edx,-8; jmp edge_y_apply;
            check_bottom: cmp eax,499; jl edge_y_apply; mov edx,8;
            edge_y_apply: test edx,edx; jz edge_done;
            mov eax,dword ptr [ebx+0x145000]; shl eax,4; mov ecx,dword ptr [ebx+eax+0x145704];
            mov eax,edx; imul eax,ecx; add eax,dword ptr [ebx+0x1450d4]; cdq; mov edi,504; idiv edi;
            mov dword ptr [ebx+0x1450d4],edx;
            cmp ecx,504; jg virtual_y;
            movzx edi,byte ptr [ebx+0xe5202]; shl edi,2;
            add dword ptr [ebx+edi+0xe4f24],eax; add dword ptr [ebx+edi+0xe4f3c],eax; jmp edge_done;
            virtual_y: add dword ptr [ebx+0x145088],eax;
            mov edx,dword ptr [ebx+0x145088]; mov eax,252; sub eax,ecx;
            cmp edx,eax; jge virtual_y_upper; mov edx,eax;
            virtual_y_upper: cmp edx,252; jle virtual_y_store; mov edx,252;
            virtual_y_store: mov dword ptr [ebx+0x145088],edx;
            edge_done: mov byte ptr [ebx+0xde558],1;
            done: popad; popfd; ret;
        ''')
    begin_program = f'''
        mov esi,dword ptr [ebx+0x14500c];
        mov dword ptr [ebx+0x14500c],0;
        mov dword ptr [ebx+0x145004],0;
        {f'call {hex(menu_install)};' if wide_range else ''}
        mov eax,dword ptr [ebx+0x145000]; cmp eax,{maximum_index}; ja passthrough;
        cmp eax,{native_index}; je passthrough;
        cmp dword ptr [ebx+0xe543c],13; jne passthrough;
        cmp dword ptr [ebx+0x107ed8],1792; jne passthrough;
        cmp dword ptr [ebx+0x107edc],504; jne passthrough;
        cmp dword ptr [ebx+0x107ec4],0; je passthrough;
        cmp word ptr [ebx+0xe11be],0; jne passthrough;
        cmp byte ptr [ebx+0xe1204],0; jne passthrough;
        movzx edx,word ptr [ebx+0xe2814]; test edx,edx; je eligible;
        cmp edx,11; jne passthrough;
        eligible: mov dword ptr [ebx+0x14500c],eax;
        shl eax,4;
        lea esi,[ebx+eax+0x145700]; lea edi,[ebx+0x145010];
        mov ecx,16; cld; rep movsb;
        cmp dword ptr [ebx+0x145080],0; je stored_view_done;
        mov eax,dword ptr [ebx+0x145084]; mov dword ptr [ebx+0x145018],eax;
        mov eax,dword ptr [ebx+0x145088]; mov dword ptr [ebx+0x14501c],eax;
        stored_view_done:
        call {hex(map_mouse)};
        mov dword ptr [ebx+0x145004],1;
        mov byte ptr [ebx+0xde558],1; jmp tracking;
        passthrough: test esi,esi; je tracking;
        mov byte ptr [ebx+0xde558],1;
        tracking: popad; popfd; jmp 0x47ba30;
    '''
    if wide_range:
        begin_program = begin_program.replace('eligible: mov dword ptr [ebx+0x14500c],eax;',
            'eligible: mov dword ptr [ebx+0x14500c],eax; inc dword ptr [ebx+0x14500c];')
        begin_program = begin_program.replace('mov dword ptr [ebx+0x145004],0;',
            'mov dword ptr [ebx+0x145004],0; mov dword ptr [ebx+0x145030],0;')
    begin = hook('world-begin',begin_program)
    tiled = None
    if wide_range:
        tiled = hook('tiled-world',f'''
            cmp dword ptr [ebx+0x145004],1; jne original;
            cmp dword ptr [ebx+0x145010],1792; jle original;
            movzx eax,byte ptr [ebx+0xe5202]; shl eax,2;
            mov dword ptr [ebx+0x145218],eax;
            cmp dword ptr [ebx+0x145000],0; jne save_camera;
            shr eax,2; push 64; push 64; push eax; call 0x47be80; add esp,12;
            save_camera: mov edi,dword ptr [ebx+0x145218];
            mov eax,dword ptr [ebx+edi+0xe4f18]; mov dword ptr [ebx+0x145210],eax;
            mov eax,dword ptr [ebx+edi+0xe4f24]; mov dword ptr [ebx+0x145214],eax;
            mov eax,dword ptr [ebx+0x107ec4]; mov dword ptr [ebx+0x14521c],eax;
            mov eax,dword ptr [ebx+0x107ee0]; mov dword ptr [ebx+0x145220],eax;
            mov eax,dword ptr [ebx+0x145010]; add eax,1791; cdq; mov ecx,1792; idiv ecx;
            mov dword ptr [ebx+0x145200],eax;
            lea esi,[ebx+0x107f08]; lea edi,[ebx+0x145240]; mov ecx,24; cld; rep movsb;
            mov dword ptr [ebx+0x145260],0;
            mov dword ptr [ebx+0x145264],0;
            mov dword ptr [ebx+0x145268],0;
            mov dword ptr [ebx+0x145208],0;
            tile_row: mov dword ptr [ebx+0x145204],0;
            tile:
            mov edi,dword ptr [ebx+0x145218];
            mov eax,dword ptr [ebx+0x145204]; imul eax,eax,1792;
            add eax,dword ptr [ebx+0x145018];
            mov esi,eax; add eax,dword ptr [ebx+0x145210];
            mov dword ptr [ebx+edi+0xe4f18],eax;
            mov eax,dword ptr [ebx+0x145208]; imul eax,eax,504;
            add eax,dword ptr [ebx+0x14501c];
            mov ebp,eax; add eax,dword ptr [ebx+0x145214];
            mov dword ptr [ebx+edi+0xe4f24],eax;
            xor edi,edi;
            local_mouse: mov eax,dword ptr [ebx+edi*4+0x145240];
            test edi,1; jnz local_y;
            sub eax,esi; jmp local_store;
            local_y: sub eax,ebp;
            local_store: mov dword ptr [ebx+edi*4+0x107f08],eax;
            inc edi; cmp edi,6; jl local_mouse;
            mov byte ptr [ebx+0xde558],1;
            mov word ptr [ebx+0xde58c],0;
            mov word ptr [ebx+0xde5ba],0;
            mov byte ptr [ebx+0xde5bc],0;
            call 0x409b50;
            cmp dword ptr [ebx+0x107f10],0; jl sample_tile;
            cmp dword ptr [ebx+0x107f10],1792; jge sample_tile;
            cmp dword ptr [ebx+0x107f14],0; jl sample_tile;
            cmp dword ptr [ebx+0x107f14],504; jge sample_tile;
            movzx eax,word ptr [ebx+0xde58c]; mov dword ptr [ebx+0x145260],eax;
            movzx eax,word ptr [ebx+0xde5ba]; mov dword ptr [ebx+0x145264],eax;
            movzx eax,byte ptr [ebx+0xde5bc]; mov dword ptr [ebx+0x145268],eax;
            sample_tile:
            mov eax,dword ptr [ebx+0x145204]; imul eax,eax,1792;
            imul eax,eax,1792; add eax,dword ptr [ebx+0x145010]; dec eax; cdq;
            idiv dword ptr [ebx+0x145010]; mov dword ptr [ebx+0x145224],eax;
            mov eax,dword ptr [ebx+0x145204]; inc eax; imul eax,eax,1792;
            imul eax,eax,1792; add eax,dword ptr [ebx+0x145010]; dec eax; cdq;
            idiv dword ptr [ebx+0x145010]; cmp eax,1792; jle x_end; mov eax,1792;
            x_end: mov dword ptr [ebx+0x145228],eax;
            mov eax,dword ptr [ebx+0x145208]; imul eax,eax,504;
            imul eax,eax,504; add eax,dword ptr [ebx+0x145014]; dec eax; cdq;
            idiv dword ptr [ebx+0x145014]; mov dword ptr [ebx+0x14522c],eax;
            mov eax,dword ptr [ebx+0x145208]; inc eax; imul eax,eax,504;
            imul eax,eax,504; add eax,dword ptr [ebx+0x145014]; dec eax; cdq;
            idiv dword ptr [ebx+0x145014]; cmp eax,504; jle y_end; mov eax,504;
            y_end: mov dword ptr [ebx+0x145230],eax;
            mov ebp,dword ptr [ebx+0x14522c];
            sample_row:
            mov eax,ebp; imul eax,dword ptr [ebx+0x145014]; cdq; mov ecx,504; idiv ecx;
            mov ecx,dword ptr [ebx+0x145208]; imul ecx,ecx,504; sub eax,ecx;
            imul eax,dword ptr [ebx+0x145220]; add eax,dword ptr [ebx+0x14521c];
            mov esi,eax;
            mov eax,ebp; imul eax,eax,1792; add eax,dword ptr [ebx+0x145224];
            lea edi,[ebx+eax+0x148000];
            mov dword ptr [ebx+0x145270],0;
            mov eax,dword ptr [ebx+0x145224]; mov dword ptr [ebx+0x145270],eax;
            sample_pixel: mov eax,dword ptr [ebx+0x145270]; imul eax,dword ptr [ebx+0x145010];
            cdq; mov ecx,1792; idiv ecx;
            mov ecx,dword ptr [ebx+0x145204]; imul ecx,ecx,1792; sub eax,ecx;
            mov al,byte ptr [esi+eax];
            copy_pixel: mov byte ptr [edi],al;
            inc edi; inc dword ptr [ebx+0x145270]; mov eax,dword ptr [ebx+0x145270]; cmp eax,dword ptr [ebx+0x145228]; jl sample_pixel;
            inc ebp; cmp ebp,dword ptr [ebx+0x145230]; jl sample_row;
            inc dword ptr [ebx+0x145204];
            mov eax,dword ptr [ebx+0x145204]; cmp eax,dword ptr [ebx+0x145200]; jl tile;
            inc dword ptr [ebx+0x145208];
            mov eax,dword ptr [ebx+0x145208]; cmp eax,dword ptr [ebx+0x145200]; jl tile_row;
            mov edi,dword ptr [ebx+0x145218];
            mov eax,dword ptr [ebx+0x145210];
            mov dword ptr [ebx+edi+0xe4f18],eax; mov dword ptr [ebx+edi+0xe4f30],eax;
            mov eax,dword ptr [ebx+0x145214];
            mov dword ptr [ebx+edi+0xe4f24],eax; mov dword ptr [ebx+edi+0xe4f3c],eax;
            mov eax,dword ptr [ebx+0x145260]; mov word ptr [ebx+0xde58c],ax;
            mov eax,dword ptr [ebx+0x145264]; mov word ptr [ebx+0xde5ba],ax;
            mov eax,dword ptr [ebx+0x145268]; mov byte ptr [ebx+0xde5bc],al;
            lea esi,[ebx+0x145240]; lea edi,[ebx+0x107f08]; mov ecx,24; cld; rep movsb;
            lea esi,[ebx+0x148000]; mov edi,dword ptr [ebx+0x14521c]; mov ebp,504;
            copy_output: mov ecx,1792; cld; rep movsb;
            add edi,dword ptr [ebx+0x145220]; sub edi,1792;
            dec ebp; jnz copy_output;
            mov dword ptr [ebx+0x145030],1;
            popad; popfd; ret;
            original: popad; popfd; jmp 0x409b50;
        ''')
    compose_program = f'''
        cmp dword ptr [ebx+0x145004],1; jne hud;
        call {hex(restore_mouse)};
        mov dword ptr [ebx+0x145004],0;
        mov esi,dword ptr [ebx+0x107ec4]; test esi,esi; je hud;
        mov dword ptr [ebx+0x145020],esi;
        mov eax,dword ptr [ebx+0x107ee0]; cmp eax,1792; jl hud;
        mov dword ptr [ebx+0x145024],eax;
        imul eax,dword ptr [ebx+0x14501c]; add esi,eax;
        add esi,dword ptr [ebx+0x145018];
        lea edi,[ebx+0x148000]; mov ebp,dword ptr [ebx+0x145014];
        copy_row: mov ecx,dword ptr [ebx+0x145010]; cld; rep movsb;
        add esi,dword ptr [ebx+0x145024]; sub esi,dword ptr [ebx+0x145010];
        dec ebp; jnz copy_row;
        xor ebp,ebp;
        output_row:
        mov eax,ebp; imul eax,dword ptr [ebx+0x145014]; cdq;
        mov ecx,504; idiv ecx;
        imul eax,dword ptr [ebx+0x145010]; lea esi,[ebx+eax+0x148000];
        mov eax,ebp; imul eax,dword ptr [ebx+0x145024];
        add eax,dword ptr [ebx+0x145020]; mov edi,eax;
        xor edx,edx; mov ecx,1792;
        output_pixel: mov al,byte ptr [esi]; mov byte ptr [edi],al; inc edi;
        add edx,dword ptr [ebx+0x145010]; cmp edx,1792; jl same_source;
        sub edx,1792; inc esi;
        same_source: dec ecx; jnz output_pixel;
        inc ebp; cmp ebp,504; jl output_row;
        hud: popad; popfd; jmp 0x43b8d0;
    '''
    if wide_range:
        compose_program = compose_program.replace('mov dword ptr [ebx+0x145004],0;',
            'mov dword ptr [ebx+0x145004],0; cmp dword ptr [ebx+0x145030],1; je tiled_done; cmp dword ptr [ebx+0x145010],1792; jg tiled_done;')
        compose_program = compose_program.replace('hud: popad; popfd;',
            'tiled_done: mov dword ptr [ebx+0x145030],0; hud: inc dword ptr [ebx+0x145034]; popad; popfd;')
    map_cur = hook('map-cursor',f'''
        cmp dword ptr [ebx+0x14500c],0; je original;
        call {hex(map_mouse)};
        call 0x47bd40;
        call {hex(restore_mouse)};
        popad; popfd; ret;
        original: popad; popfd; jmp 0x47bd40;
    ''')
    colour_lut = None
    if wide_range and colour_filter:
        # Quantised sharp-bilinear horizontal filtering through the game's own
        # active 256x256 ghost table.  Integer magnifications remain pixel-exact.
        compose_program = compose_program.replace('xor edx,edx; mov ecx,1792;',
            'xor edx,edx; mov dword ptr [ebx+0x145418],0; mov ecx,1792;')
        compose_program = compose_program.replace(
            'output_pixel: mov al,byte ptr [esi]; mov byte ptr [edi],al; inc edi;',
            '''output_pixel:
            movzx eax,byte ptr [esi]; mov dword ptr [ebx+0x14541c],eax;
            mov eax,dword ptr [ebx+0x107ec8]; test eax,eax; je filtered_done;
            cmp dword ptr [ebx+0x145010],896; je filtered_done;
            cmp dword ptr [ebx+0x145010],448; je filtered_done;
            cmp dword ptr [ebx+0x145010],256; je filtered_done;
            cmp dword ptr [ebx+0x145010],224; je filtered_done;
            cmp dword ptr [ebx+0x145010],128; je filtered_done;
            mov eax,dword ptr [ebx+0x145010]; dec eax;
            cmp dword ptr [ebx+0x145418],eax; jge filtered_done;
            cmp edx,299; jl filtered_done;
            cmp edx,896; jl blend_one_third;
            cmp edx,1493; jge use_next;
            movzx eax,byte ptr [esi]; shl eax,8; mov al,byte ptr [esi+1];
            mov dword ptr [ebx+0x145420],eax; mov eax,dword ptr [ebx+0x107ec8];
            add eax,dword ptr [ebx+0x145420]; movzx eax,byte ptr [eax]; mov dword ptr [ebx+0x14541c],eax; jmp filtered_done;
            blend_one_third:
            movzx eax,byte ptr [esi+1]; shl eax,8; mov al,byte ptr [esi];
            mov dword ptr [ebx+0x145420],eax; mov eax,dword ptr [ebx+0x107ec8];
            add eax,dword ptr [ebx+0x145420]; movzx eax,byte ptr [eax]; mov dword ptr [ebx+0x14541c],eax; jmp filtered_done;
            use_next: movzx eax,byte ptr [esi+1]; mov dword ptr [ebx+0x14541c],eax;
            filtered_done: mov eax,dword ptr [ebx+0x14541c]; mov byte ptr [edi],al; inc edi;''')
        compose_program = compose_program.replace('sub edx,1792; inc esi;',
            'sub edx,1792; inc esi; inc dword ptr [ebx+0x145418];')
    compose = hook('world-compose',compose_program)
    adaptive_present = None
    if wide_range and adaptive_aspect:
        adaptive_present = hook('adaptive-aspect-present','''
            cmp dword ptr [ebx+0xe543c],13; jne lowres;
            mov ecx,dword ptr [ebx+0x145430]; cmp ecx,640; jl passthrough; cmp ecx,1792; jge passthrough;
            mov esi,dword ptr [ebx+0x107ec4]; test esi,esi; je passthrough;
            mov dword ptr [ebx+0x145440],esi; mov dword ptr [ebx+0x145434],esi; mov dword ptr [ebx+0x145438],ecx;
            mov eax,1792; sub eax,ecx; sar eax,1; add esi,eax;
            mov dword ptr [ebx+0x14543c],esi; lea edi,[ebx+0x148000]; mov ebp,504;
            aspect_row: mov esi,dword ptr [ebx+0x14543c]; xor edx,edx; mov ecx,1792;
            aspect_pixel: mov al,byte ptr [esi]; mov byte ptr [edi],al; inc edi;
            add edx,dword ptr [ebx+0x145438]; cmp edx,1792; jl aspect_same;
            sub edx,1792; inc esi;
            aspect_same: dec ecx; jnz aspect_pixel;
            mov eax,dword ptr [ebx+0x145434]; add eax,dword ptr [ebx+0x107ee0]; mov dword ptr [ebx+0x145434],eax;
            mov ecx,dword ptr [ebx+0x145438]; mov edx,1792; sub edx,ecx; sar edx,1; add eax,edx; mov dword ptr [ebx+0x14543c],eax;
            dec ebp; jnz aspect_row;
            lea eax,[ebx+0x148000]; mov dword ptr [ebx+0x107ec4],eax;
            lea eax,[ebx+0x145440]; mov dword ptr [esp+28],eax;
            lea eax,[ebx+0x107ec4]; mov dword ptr [esp+20],eax;
            popad; popfd; push eax; push edx; call 0x490d00; pop edx; pop eax;
            mov ecx,dword ptr [eax]; mov dword ptr [edx],ecx; ret;
            lowres: cmp dword ptr [ebx+0x107ed8],640; jne passthrough; cmp dword ptr [ebx+0x107edc],480; jne passthrough;
            mov ecx,dword ptr [ebx+0x145430]; cmp ecx,672; jle passthrough;
            mov eax,430080; cdq; idiv ecx; and eax,0xfffffffe; cmp eax,2; jge low_width_ready; mov eax,2;
            low_width_ready: mov dword ptr [ebx+0x145444],eax;
            mov esi,dword ptr [ebx+0x107ec4]; test esi,esi; je passthrough;
            mov dword ptr [ebx+0x145440],esi; mov dword ptr [ebx+0x145434],esi;
            lea edi,[ebx+0x148000]; xor eax,eax; mov ecx,76800; cld; rep stosd;
            mov ecx,dword ptr [ebx+0x145444]; mov eax,640; sub eax,ecx; sar eax,1;
            lea edi,[ebx+eax+0x148000]; mov ebp,480;
            low_row: mov esi,dword ptr [ebx+0x145434]; xor edx,edx; mov ecx,dword ptr [ebx+0x145444];
            low_pixel: mov al,byte ptr [esi]; mov byte ptr [edi],al; inc edi; add edx,640;
            low_advance: cmp edx,dword ptr [ebx+0x145444]; jl low_same; sub edx,dword ptr [ebx+0x145444]; inc esi; jmp low_advance;
            low_same: dec ecx; jnz low_pixel;
            mov eax,640; sub eax,dword ptr [ebx+0x145444]; add edi,eax;
            add dword ptr [ebx+0x145434],640; dec ebp; jnz low_row;
            lea eax,[ebx+0x148000]; mov dword ptr [ebx+0x107ec4],eax;
            lea eax,[ebx+0x145440]; mov dword ptr [esp+28],eax;
            lea eax,[ebx+0x107ec4]; mov dword ptr [esp+20],eax;
            popad; popfd; push eax; push edx; call 0x490d00; pop edx; pop eax;
            mov ecx,dword ptr [eax]; mov dword ptr [edx],ecx; ret;
            passthrough: popad; popfd; jmp 0x490d00;
        ''')
    wheel_program = '''
        mov eax,dword ptr [ebp+0x0c]; mov dword ptr [ebp-0x18],eax;
        cmp dword ptr [ebx+0x145448],1; jne adaptive_dispatch;
        cmp eax,5; jne adaptive_mouse;
        mov eax,dword ptr [ebp+0x14]; movzx ecx,ax; shr eax,16; movzx eax,ax; test eax,eax; je original_message;
        cmp ecx,640; jne adaptive_size_real; cmp eax,480; je original_message;
        adaptive_size_real:
        imul ecx,504; xchg eax,ecx; cdq; idiv ecx;
        cmp eax,640; jge adaptive_min_ready; mov eax,640;
        adaptive_min_ready: cmp eax,1792; jle adaptive_max_ready; mov eax,1792;
        adaptive_max_ready: and eax,0xfffffffe; mov dword ptr [ebx+0x145430],eax; mov byte ptr [ebx+0xde558],1; jmp original_message;
        adaptive_mouse: cmp eax,0x200; jb adaptive_dispatch; cmp eax,0x209; ja adaptive_dispatch;
        cmp dword ptr [ebx+0x107ed8],640; jne adaptive_world_mouse;
        mov ecx,dword ptr [ebx+0x145430]; cmp ecx,672; jle adaptive_dispatch;
        mov eax,430080; cdq; idiv ecx; and eax,0xfffffffe; mov ecx,eax;
        mov eax,dword ptr [ebp+0x14]; movzx edx,ax; mov edi,640; sub edi,ecx; sar edi,1; sub edx,edi;
        test edx,edx; jns low_mouse_nonnegative; xor edx,edx;
        low_mouse_nonnegative: imul edx,640; mov eax,edx; cdq; idiv ecx; cmp eax,639; jle low_mouse_ready; mov eax,639;
        low_mouse_ready: mov edx,dword ptr [ebp+0x14]; and edx,0xffff0000; and eax,0xffff; or eax,edx; mov dword ptr [ebp+0x14],eax; jmp adaptive_dispatch;
        adaptive_world_mouse: cmp dword ptr [ebx+0xe543c],13; jne adaptive_dispatch;
        cmp dword ptr [ebx+0x107ed8],1792; jne adaptive_dispatch;
        mov ecx,dword ptr [ebx+0x145430]; cmp ecx,1792; jge adaptive_dispatch;
        mov eax,dword ptr [ebp+0x14]; movzx edx,ax; imul edx,ecx; mov eax,edx; cdq; mov edi,1792; idiv edi;
        mov edx,1792; sub edx,ecx; sar edx,1; add eax,edx; mov edx,dword ptr [ebp+0x14]; and edx,0xffff0000; and eax,0xffff; or eax,edx; mov dword ptr [ebp+0x14],eax;
        adaptive_dispatch: mov eax,dword ptr [ebp+0x0c];
        cmp eax,0x20a; jne original_message;
        cmp word ptr [ebx+0xe2814],0; jne consume;
        cmp dword ptr [ebx+0xe543c],13; jne consume;
        cmp dword ptr [ebx+0x107ed8],1792; jne consume;
        cmp dword ptr [ebx+0x107edc],504; jne consume;
        cmp word ptr [ebx+0xe11be],0; jne consume;
        cmp byte ptr [ebx+0xe1204],0; jne consume;
        cmp byte ptr [ebx+0xde5d5],0; jne consume;
        mov eax,dword ptr [ebx+0x107f14]; cmp eax,32; jl consume;
        movsx ecx,word ptr [ebx+0xe42c6]; sub ecx,40;
        cmp eax,ecx; jl check_window;
        cmp dword ptr [ebx+0x107f10],576; jl check_window;
        cmp dword ptr [ebx+0x107f10],1216; jl consume;
        check_window: mov eax,dword ptr [ebx+0xdb1b0]; test eax,eax; je update;
        push eax; call 0x47e0b0; add esp,4; test al,al; jnz consume;
        update: mov eax,dword ptr [ebp+0x10]; sar eax,16;
        add eax,dword ptr [ebx+0x145008];
        mov ecx,dword ptr [ebx+0x145000];
        positive: cmp eax,120; jl negative;
        sub eax,120; cmp ecx,3; jge positive; inc ecx; jmp positive;
        negative: cmp eax,-120; jg commit;
        add eax,120; test ecx,ecx; je negative; dec ecx; jmp negative;
        commit: mov dword ptr [ebx+0x145008],eax;
        mov dword ptr [ebx+0x145000],ecx;
        mov byte ptr [ebx+0xde558],1;
        consume: mov dword ptr [esp+28],0; popad; popfd; jmp 0x49640c;
        original_message: mov dword ptr [esp+28],eax;
        popad; popfd; jmp 0x49618f;
    '''
    wheel_program = wheel_program.replace('cmp ecx,3;',f'cmp ecx,{maximum_index};')
    if wide_range:
        wheel_program = wheel_program.replace('cmp eax,0x20a; jne original_message;',
            'cmp dword ptr [ebx+0x1450e0],0; jne original_message; cmp eax,0x20a; jne original_message;')
        wheel_program = wheel_program.replace('cmp eax,0x20a; jne original_message;',
            'cmp eax,0x209; je middle_reset; cmp eax,0x207; je middle_center; cmp eax,0x204; je pan_down; cmp eax,0x205; je pan_up; cmp eax,0x200; je pan_move; cmp eax,0x20a; jne original_message;')
        wheel_program = wheel_program.replace('''commit: mov dword ptr [ebx+0x145008],eax;
        mov dword ptr [ebx+0x145000],ecx;
        mov byte ptr [ebx+0xde558],1;''',f'''commit: mov dword ptr [ebx+0x145008],eax;
        mov eax,dword ptr [ebx+0x107f10]; test eax,eax; jl cursor_x_bad; cmp eax,1792; jge cursor_x_bad;
        mov dword ptr [ebx+0x1450a0],eax; jmp cursor_x_ready;
        cursor_x_bad: cmp dword ptr [ebx+0x1450a8],0; jne cursor_x_ready; mov dword ptr [ebx+0x1450a0],896;
        cursor_x_ready: mov eax,dword ptr [ebx+0x107f14]; test eax,eax; jl cursor_y_bad; cmp eax,504; jge cursor_y_bad;
        mov dword ptr [ebx+0x1450a4],eax; mov dword ptr [ebx+0x1450a8],1; jmp cursor_y_ready;
        cursor_y_bad: cmp dword ptr [ebx+0x1450a8],0; jne cursor_y_ready; mov dword ptr [ebx+0x1450a4],252; mov dword ptr [ebx+0x1450a8],1;
        cursor_y_ready:
        mov edi,dword ptr [ebx+0x145000]; mov eax,edi; shl eax,4;
        mov esi,dword ptr [ebx+eax+0x145700]; mov ebp,dword ptr [ebx+eax+0x145704];
        mov edx,dword ptr [ebx+eax+0x145708]; cmp dword ptr [ebx+0x145080],0; je old_x;
        mov edx,dword ptr [ebx+0x145084]; old_x:
        push edx; mov eax,dword ptr [ebx+0x1450a0]; imul eax,esi; cdq; mov esi,1792; idiv esi; pop edx; add edx,eax;
        mov eax,ecx; shl eax,4; mov esi,dword ptr [ebx+eax+0x145700]; sar esi,1; sub edx,esi;
        movzx edi,byte ptr [ebx+0xe5202]; shl edi,2;
        add dword ptr [ebx+edi+0xe4f18],edx; add dword ptr [ebx+edi+0xe4f30],edx;
        mov eax,dword ptr [ebx+0x145000]; shl eax,4; mov edx,dword ptr [ebx+eax+0x14570c]; cmp dword ptr [ebx+0x145080],0; je old_y;
        mov edx,dword ptr [ebx+0x145088]; old_y:
        push edx; mov eax,dword ptr [ebx+0x1450a4]; imul eax,ebp; cdq; mov ebp,504; idiv ebp; pop edx; add edx,eax;
        mov eax,ecx; shl eax,4; mov ebp,dword ptr [ebx+eax+0x145704]; sar ebp,1; sub edx,ebp;
        movzx edi,byte ptr [ebx+0xe5202]; shl edi,2;
        add dword ptr [ebx+edi+0xe4f24],edx; add dword ptr [ebx+edi+0xe4f3c],edx;
        mov dword ptr [ebx+0x145084],0; mov dword ptr [ebx+0x145088],0; mov dword ptr [ebx+0x145080],1;
        mov dword ptr [ebx+0x145000],ecx;
        mov byte ptr [ebx+0xde558],1;''')
        wheel_program = wheel_program.replace('''original_message: mov dword ptr [esp+28],eax;''',f'''middle_reset:
        cmp word ptr [ebx+0xe2814],0; jne original_message;
        cmp dword ptr [ebx+0xe543c],13; jne original_message;
        mov dword ptr [ebx+0x145000],{native_index}; mov dword ptr [ebx+0x145008],0;
        mov dword ptr [ebx+0x145080],1; mov dword ptr [ebx+0x145084],0; mov dword ptr [ebx+0x145088],0;
        mov dword ptr [ebx+0x145094],0; mov byte ptr [ebx+0xde558],1; jmp consume;
        middle_center:
        cmp word ptr [ebx+0xe2814],0; jne original_message;
        cmp dword ptr [ebx+0xe543c],13; jne original_message;
        cmp dword ptr [ebx+0x107ed8],1792; jne original_message;
        mov eax,dword ptr [ebp+0x14]; movzx edx,ax; shr eax,16; movzx eax,ax; mov dword ptr [ebx+0x1450f0],eax;
        cmp edx,0; jl original_message; cmp edx,1792; jge original_message;
        cmp eax,32; jl original_message; mov ecx,dword ptr [ebx+0xe42c6]; sub ecx,40; cmp eax,ecx; jge original_message;
        mov ecx,dword ptr [ebx+0x145000]; shl ecx,4; mov ebp,ecx;
        cmp dword ptr [ebx+0x145080],0; jne middle_view_ready;
        mov ecx,dword ptr [ebx+ebp+0x145708]; mov dword ptr [ebx+0x145084],ecx;
        mov ecx,dword ptr [ebx+ebp+0x14570c]; mov dword ptr [ebx+0x145088],ecx; mov dword ptr [ebx+0x145080],1;
        middle_view_ready:
        sub edx,896; imul edx,dword ptr [ebx+ebp+0x145700]; mov eax,edx; cdq; mov ecx,1792; idiv ecx;
        cmp dword ptr [ebx+ebp+0x145700],1792; jg middle_virtual_x;
        movzx edi,byte ptr [ebx+0xe5202]; shl edi,2; add dword ptr [ebx+edi+0xe4f18],eax; add dword ptr [ebx+edi+0xe4f30],eax; jmp middle_y;
        middle_virtual_x: add dword ptr [ebx+0x145084],eax; mov ecx,dword ptr [ebx+ebp+0x145700];
        mov edx,dword ptr [ebx+0x145084]; mov eax,896; sub eax,ecx; cmp edx,eax; jge middle_x_upper; mov edx,eax;
        middle_x_upper: cmp edx,896; jle middle_x_store; mov edx,896; middle_x_store: mov dword ptr [ebx+0x145084],edx;
        middle_y: mov eax,dword ptr [ebx+0x1450f0]; sub eax,252; imul eax,dword ptr [ebx+ebp+0x145704]; cdq; mov ecx,504; idiv ecx;
        cmp dword ptr [ebx+ebp+0x145704],504; jg middle_virtual_y;
        movzx edi,byte ptr [ebx+0xe5202]; shl edi,2; add dword ptr [ebx+edi+0xe4f24],eax; add dword ptr [ebx+edi+0xe4f3c],eax; jmp middle_done;
        middle_virtual_y: add dword ptr [ebx+0x145088],eax; mov ecx,dword ptr [ebx+ebp+0x145704];
        mov edx,dword ptr [ebx+0x145088]; mov eax,252; sub eax,ecx; cmp edx,eax; jge middle_y_upper; mov edx,eax;
        middle_y_upper: cmp edx,252; jle middle_y_store; mov edx,252; middle_y_store: mov dword ptr [ebx+0x145088],edx;
        middle_done: mov byte ptr [ebx+0xde558],1; jmp consume;
        pan_down:
        cmp word ptr [ebx+0xe2814],0; jne original_message;
        cmp dword ptr [ebx+0xe543c],13; jne original_message;
        cmp dword ptr [ebx+0x107ed8],1792; jne original_message;
        mov eax,dword ptr [ebp+0x14]; movzx edx,ax; shr eax,16; movzx eax,ax;
        cmp eax,32; jl original_message; mov ecx,dword ptr [ebx+0xe42c6]; sub ecx,40; cmp eax,ecx; jge original_message;
        mov dword ptr [ebx+0x145098],edx; mov dword ptr [ebx+0x14509c],eax;
        mov dword ptr [ebx+0x1450b0],edx; mov dword ptr [ebx+0x1450b4],eax;
        cmp dword ptr [ebx+0x1450b8],0; jne pan_screen_ready;
        lea eax,[ebx+0x145680]; push eax; call dword ptr [ebx+0x11c5a4]; test eax,eax; je pan_screen_ready;
        lea ecx,[ebx+0x14568b]; push ecx; push eax; call dword ptr [ebx+0x11c518]; mov dword ptr [ebx+0x1450b8],eax;
        pan_screen_ready: cmp dword ptr [ebx+0x1450b8],0; je pan_screen_saved;
        lea eax,[ebx+0x1450b0]; push eax; push dword ptr [ebp+8]; call dword ptr [ebx+0x1450b8];
        pan_screen_saved:
        cmp dword ptr [ebx+0x145080],0; jne pan_armed;
        mov eax,dword ptr [ebx+0x145018]; mov dword ptr [ebx+0x145084],eax;
        mov eax,dword ptr [ebx+0x14501c]; mov dword ptr [ebx+0x145088],eax;
        mov dword ptr [ebx+0x145080],1;
        pan_armed: mov dword ptr [ebx+0x145094],1; jmp consume;
        pan_up: cmp dword ptr [ebx+0x145094],0; je original_message;
        cmp dword ptr [ebx+0x145094],1; jne pan_release_drag;
        mov dword ptr [ebx+0x145094],0; mov dword ptr [ebx+0x1450e0],1;
        mov eax,dword ptr [ebx+0x14509c]; shl eax,16; or eax,dword ptr [ebx+0x145098];
        push eax; push 2; push 0x204; push dword ptr [ebp+8];
        mov ecx,dword ptr [ebp-0x14]; call 0x49617d;
        mov dword ptr [ebx+0x1450e0],0; jmp original_message;
        pan_release_drag: mov dword ptr [ebx+0x145094],0; jmp consume;
        pan_move: mov eax,dword ptr [ebp+0x14]; movzx edx,ax; shr eax,16; movzx eax,ax;
        mov dword ptr [ebx+0x1450c0],edx; mov dword ptr [ebx+0x1450c4],eax; mov dword ptr [ebx+0x1450c8],1;
        cmp dword ptr [ebx+0x145094],0; je edge_move;
        mov eax,dword ptr [ebp+0x14]; movzx edi,ax; shr eax,16; movzx eax,ax;
        mov edx,edi; sub edx,dword ptr [ebx+0x145098]; mov esi,eax; sub esi,dword ptr [ebx+0x14509c];
        cmp dword ptr [ebx+0x145094],2; je pan_threshold_met;
        cmp edx,6; jge pan_threshold_met; cmp edx,-6; jle pan_threshold_met;
        cmp esi,6; jge pan_threshold_met; cmp esi,-6; jle pan_threshold_met;
        jmp original_message;
        pan_threshold_met: mov dword ptr [ebx+0x145094],2;
        test edx,edx; jne pan_delta_ready; test esi,esi; je consume;
        pan_delta_ready:
        mov eax,dword ptr [ebx+0x145000];
        cmp word ptr [ebx+0xe11be],0; jne pan_native_scale;
        cmp byte ptr [ebx+0xe1204],0; je pan_scale_ready;
        pan_native_scale: mov eax,{native_index};
        pan_scale_ready: shl eax,4; mov ebp,eax;
        mov ecx,dword ptr [ebx+ebp+0x145700]; push ecx; mov eax,edx; imul eax,ecx; cdq; mov edi,1792; idiv edi; pop ecx;
        cmp ecx,1792; jg pan_virtual_x;
        movzx edi,byte ptr [ebx+0xe5202]; shl edi,2; sub dword ptr [ebx+edi+0xe4f18],eax; sub dword ptr [ebx+edi+0xe4f30],eax; jmp pan_x_done;
        pan_virtual_x: sub dword ptr [ebx+0x145084],eax; cmp ecx,1792; jle pan_x_close;
        mov edx,dword ptr [ebx+0x145084]; mov eax,896; sub eax,ecx; cmp edx,eax; jge pan_x_upper; mov edx,eax;
        pan_x_upper: cmp edx,896; jle pan_x_store_wide; mov edx,896;
        pan_x_store_wide: mov dword ptr [ebx+0x145084],edx; jmp pan_x_done;
        pan_x_close:
        mov edx,dword ptr [ebx+0x145084]; test edx,edx; jns pan_x_nonnegative; xor edx,edx;
        pan_x_nonnegative: mov eax,1792; sub eax,ecx; cmp edx,eax; jle pan_x_store; mov edx,eax;
        pan_x_store: mov dword ptr [ebx+0x145084],edx; pan_x_done:
        mov ecx,dword ptr [ebx+ebp+0x145704]; push ecx; mov eax,esi; imul eax,ecx; cdq; mov edi,504; idiv edi; pop ecx;
        cmp ecx,504; jg pan_virtual_y;
        movzx edi,byte ptr [ebx+0xe5202]; shl edi,2; sub dword ptr [ebx+edi+0xe4f24],eax; sub dword ptr [ebx+edi+0xe4f3c],eax; jmp pan_y_done;
        pan_virtual_y: sub dword ptr [ebx+0x145088],eax; cmp ecx,504; jle pan_y_close;
        mov edx,dword ptr [ebx+0x145088]; mov eax,252; sub eax,ecx; cmp edx,eax; jge pan_y_upper; mov edx,eax;
        pan_y_upper: cmp edx,252; jle pan_y_store_wide; mov edx,252;
        pan_y_store_wide: mov dword ptr [ebx+0x145088],edx; jmp pan_y_done;
        pan_y_close:
        mov edx,dword ptr [ebx+0x145088]; test edx,edx; jns pan_y_nonnegative; xor edx,edx;
        pan_y_nonnegative: mov eax,504; sub eax,ecx; cmp edx,eax; jle pan_y_store; mov edx,eax;
        pan_y_store: mov dword ptr [ebx+0x145088],edx; pan_y_done:
        mov byte ptr [ebx+0xde558],1;
        cmp dword ptr [ebx+0x1450b8],0; je pan_cursor_done;
        push dword ptr [ebx+0x1450b4]; push dword ptr [ebx+0x1450b0]; call dword ptr [ebx+0x11c610];
        pan_cursor_done:
        jmp consume;
        edge_move: jmp original_message;
        original_message: mov eax,dword ptr [ebp+0x0c]; mov dword ptr [esp+28],eax;''')
    wheel = hook('wheel-message',wheel_program)
    if wide_range:
        # The existing window manager already stores button positions relative to
        # the window. Move the window itself and clear its auto-centre flags.
        window_drag = hook('silver-border-drag','''
            mov edi,dword ptr [esp+44]; test edi,edi; je original;
            cmp dword ptr [ebx+0x145300],edi; jne start;
            cmp byte ptr [ebx+0x107f2a],0; je release;
            mov eax,dword ptr [ebx+0x107f10]; sub eax,dword ptr [ebx+0x145304];
            mov edx,dword ptr [ebx+0x107f14]; sub edx,dword ptr [ebx+0x145308];
            movsx ecx,word ptr [edi]; add eax,ecx;
            movsx ecx,word ptr [edi+2]; add edx,ecx;
            test eax,eax; jns x_positive; xor eax,eax;
            x_positive: mov ecx,dword ptr [ebx+0x107ed8]; movzx esi,word ptr [edi+8]; sub ecx,esi;
            cmp eax,ecx; jle x_ready; mov eax,ecx;
            x_ready: test edx,edx; jns y_positive; xor edx,edx;
            y_positive: mov ecx,dword ptr [ebx+0x107edc]; movzx esi,word ptr [edi+10]; sub ecx,esi;
            cmp edx,ecx; jle y_ready; mov edx,ecx;
            y_ready: mov word ptr [edi],ax; mov word ptr [edi+2],dx;
            and word ptr [edi+0x14],0xff9f;
            jmp remember;
            release: mov dword ptr [ebx+0x145300],0; jmp original;
            start: cmp byte ptr [ebx+0x107f27],0; je original;
            mov eax,dword ptr [ebx+0x107f10]; sub eax,dword ptr [ebx+0x107ee8];
            movsx ecx,word ptr [edi]; sub eax,ecx; test eax,eax; jl original;
            movzx ecx,word ptr [edi+8]; cmp eax,ecx; jge original;
            mov edx,dword ptr [ebx+0x107f14]; sub edx,dword ptr [ebx+0x107eec];
            movsx esi,word ptr [edi+2]; sub edx,esi; test edx,edx; jl original;
            movzx esi,word ptr [edi+10]; cmp edx,esi; jge original;
            cmp eax,14; jl accept; cmp edx,14; jl accept;
            sub ecx,14; cmp eax,ecx; jge accept;
            sub esi,14; cmp edx,esi; jl original;
            accept: mov dword ptr [ebx+0x145300],edi;
            remember: mov eax,dword ptr [ebx+0x107f10]; mov dword ptr [ebx+0x145304],eax;
            mov eax,dword ptr [ebx+0x107f14]; mov dword ptr [ebx+0x145308],eax;
            mov byte ptr [ebx+0x107f27],0; mov byte ptr [ebx+0xde558],1;
            popad; popfd; ret;
            original: popad; popfd; jmp 0x47e170;
        ''')
        branch(0x47e416,window_drag,bytes.fromhex('e855fdffff'))
        confirmation_text = hook('confirmation-text-follows-frame','''
            mov edi,dword ptr [esp+60]; test edi,edi; je original;
            cmp dword ptr [ebx+0x145320],edi; jne remember;
            test word ptr [edi+0x14],0x60; jz translate;
            remember: mov dword ptr [ebx+0x145320],edi;
            movsx eax,word ptr [edi]; mov dword ptr [ebx+0x145324],eax;
            movsx eax,word ptr [edi+2]; mov dword ptr [ebx+0x145328],eax;
            translate: movsx eax,word ptr [edi]; sub eax,dword ptr [ebx+0x145324];
            add dword ptr [esp+40],eax;
            movsx eax,word ptr [edi+2]; sub eax,dword ptr [ebx+0x145328];
            add dword ptr [esp+44],eax;
            original: popad; popfd; jmp 0x48c470;
        ''')
        branch(0x446121,confirmation_text,bytes.fromhex('e84a630400'))
        edit(0x458472,b'\x01\x00',b'\x03\x00','Confirmed Quit uses native full-exit state after network/audio cleanup')
    if wide_range:
        edge_dispatch = hook('edge-dispatch',f'''
            cmp dword ptr [ebx+0x107ed8],1792; jne original;
            cmp word ptr [ebx+0xe2814],0; jne original;
            cmp dword ptr [ebx+0x145094],0; jne skip_scroll;
            cmp word ptr [ebx+0xe11be],0; jne original;
            cmp dword ptr [ebx+0x145000],{native_index}; je original;
            call {hex(edge_scroll)};
            skip_scroll:
            popad; popfd; jmp 0x471077;
            original: popad; popfd; test cx,cx; jz no_scroll; jmp 0x471068;
            no_scroll: jmp 0x471077;
        ''')
        branch(0x471063,edge_dispatch,bytes.fromhex('6685c9740f'),kind='jmp')
    branch(0x409a58,begin,bytes.fromhex('e8d31f0700'))
    branch(0x409a8d,compose,bytes.fromhex('e83e1e0300'))
    branch(0x409af2,map_cur,bytes.fromhex('e849220700'))
    branch(0x496189,wheel,bytes.fromhex('8b450c8945e8'),kind='jmp')
    if adaptive_present is not None:
        branch(0x424ed0,adaptive_present,bytes.fromhex('e92bbe0600'),kind='jmp')
    if tiled is not None:
        branch(0x409a83,tiled,bytes.fromhex('e8c8000000'))
    if menu_setup is not None:
        for va in (0x4034ca,0x40d00d,0x41e4b3,0x42876e,0x439df5):
            branch(va,menu_setup,bytes(data[raw(va):raw(va)+5]))
        branch(0x42bbd6,startup_direct_load,bytes(data[raw(0x42bbd6):raw(0x42bbdb)]))
        branch(0x418ccc,empty_load_guard,bytes.fromhex('33db53e86c'),kind='jmp')
    path.write_bytes(data)
    manifest.update(revision=7,status='REVISION7_ZOOM_IN_PROTOTYPE',output_sha256=sha(data),
                    revision7_changes=changes,zoom_hooks=dict(begin=hex(begin),compose=hex(compose),map_cursor=hex(map_cur),map_mouse=hex(map_mouse),restore_mouse=hex(restore_mouse),wheel=hex(wheel),**({'edge_scroll':hex(edge_scroll)} if edge_scroll else {})),
                    zoom_state=hex(STATE),zoom_table=hex(TABLE),zoom_scratch=hex(SCRATCH),zoom_levels=levels,
                    mouse_wheel_zoom=True,zoom_minimum=1,zoom_maximum=2,
                    construction_zoom=False,zoom_out_below_native=False)
    if wide_range:
        manifest.update(revision=9,status='REVISION9_CURSOR_ANCHORED_ZOOM_EXPERIMENT',zoom_minimum=.1,
                        zoom_maximum=14,zoom_out_below_native=True,zoom_native_index=native_index,
                        minimum_zoom_recentres_map=True,minimum_zoom_fit_verified=False,
                          cursor_anchored_zoom=True,display_menu_reset=True,display_menu_selector=False,
                         display_menu_direct_profiles=True,display_menu_direct_modes=True,
                         display_menu_original_4x3=True,display_menu_scaling=True)
        manifest['zoom_hooks'].update(tiled_render=hex(tiled),menu_install=hex(menu_install),
                                       menu_setup=hex(menu_setup),reset_default=hex(reset_zoom),
                                       direct_display_restarts=[hex(x) for x in direct_restart_hooks],startup_direct_load=hex(startup_direct_load),empty_load_guard=hex(empty_load_guard),edge_dispatch=hex(edge_dispatch),window_drag=hex(window_drag),confirmation_text=hex(confirmation_text),**({'adaptive_present':hex(adaptive_present)} if adaptive_present else {}))
        manifest.update(adaptive_aspect=bool(adaptive_aspect),adaptive_logical_height=504,adaptive_max_width=1792)
        if colour_filter:
            manifest.update(colour_filter='active-palette ghost-table sharp bilinear for fractional zoom-in',colour_filter_enabled=True,colour_lut=None)
    (run/'experiment.json').write_text(json.dumps(manifest,indent=2))
    if wide_range:
        ini_path=run/'ddraw.ini'; ini=ini_path.read_text()
        shader_dir=run/'Shaders'; shader_dir.mkdir(exist_ok=True)
        shutil.copy2(WORK/'shaders'/'integer-nearest-fractional-bilinear.glsl',shader_dir/'IntegerSharp.glsl')
        shutil.copy2(WORK/'Restart-Display-After-Exit.cmd',run/'Restart-Display-After-Exit.cmd')
        for key,value in dict(maintas=('false' if adaptive_aspect else 'true'),savesettings='1',resizable='true',center_window='0',boxing='false',shader='Nearest Neighbor').items():
            replacement=f'{key}={value}'
            ini=re.sub(rf'^{key}=.*$',lambda _m:replacement,ini,flags=re.M)
        ini_path.write_text(ini)
    previous = WORK/'runs'/('candidate32-v7' if wide_range else 'candidate32-v6')
    if previous.exists():
        shutil.copytree(previous/'SAVE',run/'SAVE',dirs_exist_ok=True)
    print(json.dumps(dict(path=str(run),sha256=sha(data),zoom_hooks=manifest['zoom_hooks']),indent=2))

if __name__=='__main__':
    build(sys.argv[1],resume='--resume' in sys.argv,wide_range='--wide-range' in sys.argv,colour_filter='--colour-filter' in sys.argv,adaptive_aspect='--adaptive-aspect' in sys.argv,
          screen_width=int(next((x.split('=',1)[1] for x in sys.argv if x.startswith('--width=')),'1792')))
