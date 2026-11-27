"""Create isolated, hash-gated research builds. Never modifies installed game files."""
import argparse
import hashlib
import json
import shutil
import struct
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / 'ultrawide'
EXPECTED = '9ddceef86527c4f38710fba9fae0f9e86cfdef9c012690e2e915844cded4c075'

def sha(data):
    return hashlib.sha256(data).hexdigest()

def prepare(name, width, height, fullscreen=False, ui=False, absolute_mouse=False, refresh=False, backgrounds=False, scan_buffers=False):
    source = (ROOT / 'Hospital.exe').read_bytes()
    if sha(source) != EXPECTED:
        raise SystemExit('Unsupported executable hash; no changes made.')
    out = WORK / 'runs' / name
    if out.exists():
        raise SystemExit(f'Refusing to overwrite existing experiment: {out}')
    backup = WORK / 'backups' / EXPECTED
    backup.mkdir(parents=True, exist_ok=True)
    for filename in ('Hospital.exe', 'ddraw.dll', 'ddraw.ini', 'hospital.cfg', 'hospitalpatch.ini', 'Launcher.ini'):
        dest = backup / filename
        if not dest.exists():
            shutil.copy2(ROOT / filename, dest)
    out.mkdir(parents=True)
    for folder in ('ANIMS', 'DATA', 'DATAM', 'INTRO', 'LEVELS', 'QDATA', 'QDATAM', 'SOUND', 'SAVE'):
        shutil.copytree(ROOT / folder, out / folder)
    for path in ROOT.iterdir():
        if path.is_file() and path.suffix.lower() in ('.dll', '.cfg', '.ini'):
            shutil.copy2(path, out / path.name)
    edits = []
    data = bytearray(source)
    def edit(offset, before, after, purpose):
        assert data[offset:offset+len(before)] == before, (hex(offset), purpose)
        assert len(before) == len(after)
        data[offset:offset+len(before)] = after
        edits.append(dict(offset=hex(offset), before=before.hex(), after=after.hex(), purpose=purpose))
    if (width, height) != (640, 480):
        edit(0xd64e6, struct.pack('<HH', 640, 480), struct.pack('<HH', width, height), 'Mode 13 dimensions: native rendering, not output scaling')
        edit(0xaf0e4, struct.pack('<I', 640*480), struct.pack('<I', max(width*height, 640*480)), 'B_SCREEN allocation, retain room for original full-screen assets')
    def raw_va(va):
        # This supported binary's .data mapping (also checked by the source hash).
        return va-0x400000-0x1600
    if ui:
        dy = height-480
        for index, old in ((21,442),(22,442),(76,445)):
            edit(raw_va(0x4acbe0+index*16+4),struct.pack('<i',old),struct.pack('<i',old+dy),f'HiresBoxes[{index}].y: bottom-panel text clipping')
        for index, old in ((74,441),(75,467),(76,467)):
            edit(raw_va(0x4ad1d0+index*8+4),struct.pack('<i',old),struct.pack('<i',old+dy),f'HiresCoords[{index}].y: balance/reputation bottom anchoring')
        # Watch and its announcement/vaccination button are positioned above the panel.
        for index, old in ((132,350),(133,335),(134,335)):
            edit(raw_va(0x4ad1d0+index*8+4),struct.pack('<i',old),struct.pack('<i',old+dy),f'HiresCoords[{index}].y: watch bottom anchoring')
        edit(raw_va(0x4ad1d0+168*8),struct.pack('<i',638),struct.pack('<i',width-2),'Right-edge scrolling threshold follows real framebuffer width')
        edit(raw_va(0x4ad1d0+168*8+4),struct.pack('<i',476),struct.pack('<i',height-4),'Bottom-edge scrolling threshold follows real framebuffer height')
        pattern = struct.pack('<4hI',6,439,39,473,7)
        start = source.find(pattern)
        assert start >= 0 and source.find(pattern,start+1) == -1
        for index in range(15):
            p = start+index*16
            x,y,x1,y1 = struct.unpack_from('<4h',source,p)
            assert y == 439 or y == 462
            edit(p+2,struct.pack('<h',y),struct.pack('<h',y+dy),f'Panel help hotspot {index} top')
            edit(p+6,struct.pack('<h',y1),struct.pack('<h',y1+dy),f'Panel help hotspot {index} bottom')
        p = start+15*16
        assert struct.unpack_from('<4h',source,p) == (4,330,46,403)
        for delta in (2,6):
            old = struct.unpack_from('<h',source,p+delta)[0]
            edit(p+delta,struct.pack('<h',old),struct.pack('<h',old+dy),'Watch help hotspot bottom anchoring')
    if absolute_mouse:
        edit(raw_va(0x4d7f50),struct.pack('<I',1),struct.pack('<I',0),'Bullfrog mouse mode: use absolute message coordinates instead of recenter-relative deltas')
    if refresh:
        assert height < 512, 'Original bitmap stride is 16 rows; this patch retains that stride.'
        peoff = struct.unpack_from('<I',source,0x3c)[0]
        nsects = struct.unpack_from('<H',source,peoff+6)[0]
        optsize = struct.unpack_from('<H',source,peoff+20)[0]
        opt = peoff+24
        headers = opt+optsize
        sectalign,filealign = struct.unpack_from('<II',source,opt+32)
        align = lambda n,a: (n+a-1)//a*a
        last = headers+(nsects-1)*40
        vs,va,rs,rp = struct.unpack_from('<4I',source,last+8)
        newva = align(va+max(vs,rs),sectalign)
        newraw = align(len(data),filealign)
        storage = (width//32+1)*16
        newsize = 4096 if backgrounds or scan_buffers else align(storage,filealign)
        flags = 0xe0000060 if backgrounds else 0xc0000040
        header = struct.pack('<8s8I',b'.uwmod\0\0' if backgrounds else b'.uwdata\0',newsize if backgrounds or scan_buffers else storage,newva,newsize,newraw,0,0,0,flags)
        dest = headers+nsects*40
        assert source[dest:dest+40] == b'\0'*40
        edit(dest,b'\0'*40,header,'New initialized read/write section: enlarged dirty-region bitmap')
        edit(peoff+6,struct.pack('<H',nsects),struct.pack('<H',nsects+1),'PE section count')
        oldimage = struct.unpack_from('<I',source,opt+56)[0]
        edit(opt+56,struct.pack('<I',oldimage),struct.pack('<I',align(newva+newsize,sectalign)),'PE SizeOfImage')
        for at in (0x424f17,0x425080,0x453e00):
            raw = at-0x400000-0xc00+3
            edit(raw,struct.pack('<I',0x4dc964),struct.pack('<I',0x400000+newva),'Relocate dirty-region bitmap reference; existing PE base relocation retained')
        data.extend(b'\0'*(newraw-len(data)+newsize))
        edits.append(dict(offset=hex(newraw),before='',after=f'zero-filled {newsize} bytes',purpose='New dirty-region storage; 16-byte column stride retained'))
        if scan_buffers:
            assert storage <= 0x400
            groups = (
                (0x4dd0f8,0x400,((0x40acff,0),(0x40ad89,0),(0x40adb6,2),(0x40ae08,0),(0x40ae13,0),(0x40ae1b,0),(0x40ae7c,1),(0x40ae8f,2),(0x40aefa,2))),
                (0x4de500,0x600,((0x40accf,0),(0x40b7d7,0),(0x40b8d6,0))),
            )
            for oldbase,section_offset,refs in groups:
                for instruction,delta in refs:
                    start = instruction-0x400000-0xc00
                    old = struct.pack('<I',oldbase+delta)
                    at = source.find(old,start,start+12)
                    assert at >= start
                    edit(at,old,struct.pack('<I',0x400000+newva+section_offset+delta),'Relocate sprite-order/coverage array reference, preserving its existing PE relocation')
            edit(0x40acde-0x400000-0xc00,struct.pack('<I',14),struct.pack('<I',128),'Clear all 128 coverage entries (512 bytes), instead of 14 (56 bytes)')
        if backgrounds:
            assert height >= 480 and storage <= 0x800
            address = 0x400000+newva+0x800
            assert address == 0x543800, 'Preassembled PIC hook is linked for this supported PE layout.'
            code = bytes.fromhex((Path(__file__).parent/'background_hook.hex').read_text())
            assert len(code) < 0x800
            edit(newraw+0x800,b'\0'*len(code),code,'Position-independent background 640-byte row expansion hook')
            callsite = 0x40d649
            edit(callsite-0x400000-0xc00,bytes.fromhex('e802390800'),b'\xe8'+struct.pack('<i',address-callsite-5),'load_screen background load call redirected to row-expansion hook')
    (out / 'Hospital.exe').write_bytes(data)
    ini = (out / 'ddraw.ini').read_text()
    overrides = dict(width=str(width), height=str(height), fullscreen='false', windowed='true', maintas='true', savesettings='0', devmode='true', border='true', adjmouse='true', inject_resolution=f'{width}x{height}')
    if fullscreen:
        overrides.update(width='5120', height='1440', fullscreen='true', windowed='false', devmode='false')
    for key, value in overrides.items():
        import re
        ini = re.sub(rf'^{key}=.*$', f'{key}={value}', ini, flags=re.M)
    (out / 'ddraw.ini').write_text(ini)
    manifest = dict(name=name, width=width, height=height, created=datetime.now(timezone.utc).isoformat(), source_sha256=sha(source), output_sha256=sha(data), edits=edits, status='EXPERIMENTAL_UNVALIDATED', original_untouched=sha((ROOT/'Hospital.exe').read_bytes()) == EXPECTED)
    (out / 'experiment.json').write_text(json.dumps(manifest, indent=2))
    print(json.dumps(dict(name=name,width=width,height=height,output_sha256=sha(data),edits=len(edits),manifest=str(out/'experiment.json'),status=manifest['status']),indent=2))

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('name')
    parser.add_argument('width', type=int)
    parser.add_argument('height', type=int)
    parser.add_argument('--fullscreen', action='store_true')
    parser.add_argument('--ui', action='store_true')
    parser.add_argument('--absolute-mouse', action='store_true')
    parser.add_argument('--refresh', action='store_true')
    parser.add_argument('--backgrounds', action='store_true', help='Requires --refresh; expands 640x480 backgrounds without stretching')
    parser.add_argument('--scan-buffers', action='store_true', help='Requires --refresh; enlarges sprite sorting and coverage scratch arrays')
    args = parser.parse_args()
    if not (640 <= args.width <= 2048 and 360 <= args.height <= 1024):
        raise SystemExit('Outside research limits.')
    if (args.backgrounds or args.scan_buffers) and not args.refresh:
        parser.error('--backgrounds and --scan-buffers require --refresh')
    prepare(args.name, args.width, args.height, args.fullscreen, args.ui, args.absolute_mouse, args.refresh, args.backgrounds, args.scan_buffers)
