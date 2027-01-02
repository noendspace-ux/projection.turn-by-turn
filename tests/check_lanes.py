#!/usr/bin/env python3
"""Checks the lanes and exit numbers patch (native/lanes) on the real libiap2session.so, run in a CPU emulator.

  cc -O2 -Wall -Wextra -o lp-lanes.host native/lanes/lanes.c
  python3 tests/check_lanes.py ./lp-lanes.host <stock libiap2session.so> [<host livepatch of projection.ev-routing>]

Needs the unicorn and pyelftools modules, GNU binutils for ARM and the 260507 firmware's library, so it does not run on GitHub.
With the third argument (built from projection-tools, livepatch/) the library is also patched by both packages, in either order.
"""
import os
import re
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, UC_PROT_ALL
from unicorn.arm_const import (UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                               UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R9,
                               UC_ARM_REG_SP)

HERE = os.path.dirname(os.path.abspath(__file__))
LANES = os.path.join(HERE, '..', 'native', 'lanes')
BASE, HEAP, STACK, END = 0x40123000, 0x50000000, 0x7F000000, 0x60000000
R = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]
fails = 0


def check(ok, what):
    global fails
    fails += not ok
    print(('ok    ' if ok else 'FAIL  ') + what)


class Lib:
    """The library, loaded and relocated at BASE. Imports and its log functions do nothing but what the code needs of them."""

    def __init__(self, path):
        f = open(path, 'rb')
        e = ELFFile(f)
        self.uc = uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        loads = [s for s in e.iter_segments() if s['p_type'] == 'PT_LOAD']
        uc.mem_map(BASE, 0x100000, UC_PROT_ALL)
        uc.mem_map(HEAP, 0x400000, UC_PROT_ALL)
        uc.mem_map(STACK, 0x100000, UC_PROT_ALL)
        uc.mem_map(END, 0x10000, UC_PROT_ALL)
        for s in loads:
            uc.mem_write(BASE + s['p_vaddr'], s.data())
        dyn = e.get_section_by_name('.dynsym')
        self.sym = {s.name: s['st_value'] for s in dyn.iter_symbols() if s['st_value']}
        self.imports, self.heap, self.log, self.stops = {}, HEAP + 0x100000, [], {}
        for n in ('.rel.dyn', '.rel.plt'):
            for r in e.get_section_by_name(n).iter_relocations():
                at, t, s = BASE + r['r_offset'], r['r_info_type'], dyn.get_symbol(r['r_info_sym'])
                old = struct.unpack('<I', uc.mem_read(at, 4))[0]
                if t == 23:                     # R_ARM_RELATIVE
                    v = BASE + old
                elif s['st_value']:
                    v = BASE + s['st_value'] + (old if t == 2 else 0)
                else:
                    v = next((a for a, x in self.imports.items() if x == s.name), END + 0x100 + 8 * len(self.imports))
                    self.imports[v] = s.name
                    v |= 1
                uc.mem_write(at, struct.pack('<I', v))
        uc.hook_add(UC_HOOK_CODE, self.step, None, END, END + 0x10000)
        uc.hook_add(UC_HOOK_CODE, self.step, None, BASE, BASE + 0x100000)
        # the log functions, what gives the library's state, and what hands a parsed message on
        self.fake = {0x17838: lambda a: 0, 0x1785c: lambda a: 0, 0x17880: lambda a: self.log.append(a[:4]) or 0,
                     0x178a4: lambda a: 0, 0x17c48: lambda a: HEAP}
        init = e.get_section_by_name('.init_array')
        for (at,) in struct.iter_unpack('<I', bytes(uc.mem_read(BASE + init['sh_addr'], init['sh_size']))):
            if BASE <= at < BASE + 0x100000:
                self.call(at - BASE & ~1, {})

    def u32(self, a):
        return struct.unpack('<I', self.uc.mem_read(a, 4))[0]

    def args(self):
        sp = self.uc.reg_read(UC_ARM_REG_SP)
        return [self.uc.reg_read(r) for r in R] + [self.u32(sp + 4 * i) for i in range(6)]

    def libc(self, name, a):
        uc = self.uc
        if name in ('malloc', 'calloc'):
            p, self.heap = self.heap, self.heap + ((a[0] * (a[1] if name == 'calloc' else 1) + 15) & ~7)
            return p
        if name == '_ZNSt12__node_alloc11_M_allocateERj':
            p, self.heap = self.heap, self.heap + ((self.u32(a[0]) + 15) & ~7)
            return p
        size = {'memset': a[2], '__aeabi_memset': a[1], 'memcpy': a[2], 'memmove': a[2], '__aeabi_memcpy': a[2]}.get(name, 0)
        if size > 0x100000 or self.heap > HEAP + 0x200000:
            raise SystemExit('%s of %d bytes: the emulated code went wrong' % (name, size))
        if name in ('memset', '__aeabi_memset'):
            uc.mem_write(a[0], bytes([(a[1] if name == 'memset' else a[2]) & 255]) * (a[2] if name == 'memset' else a[1]))
        elif name in ('memcpy', 'memmove', '__aeabi_memcpy'):
            uc.mem_write(a[0], bytes(uc.mem_read(a[1], a[2])))
        elif name == 'strlen':
            return bytes(uc.mem_read(a[0], 4096)).index(0)
        elif name not in ('_ZNSt12__node_alloc13_M_deallocateEPvj', 'free', 'pthread_mutex_lock', 'pthread_mutex_unlock', 'gettimeofday', 'time', '__android_log_print', '__cxa_atexit',
                          '__aeabi_atexit'):
            raise SystemExit('import not handled: ' + name)
        return 0 if name.startswith(('free', 'pthread', 'get', 'time', '__android', '__cxa', '__aeabi_atexit')) else a[0]

    def step(self, uc, at, size, _):
        name, off = self.imports.get(at), at - BASE
        if at == END:
            uc.emu_stop()
        elif name or off in self.fake:
            r = self.libc(name, self.args()) if name else self.fake[off](self.args())
            uc.reg_write(UC_ARM_REG_R0, r & 0xFFFFFFFF)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif off in self.stops:
            self.hit = (self.stops[off], self.args())
            uc.emu_stop()

    def call(self, at, regs, stack=(), stops=None):
        uc, sp = self.uc, STACK + 0x80000
        self.stops, self.hit = stops or {}, None
        uc.reg_write(UC_ARM_REG_CPSR, 0x30)
        for r, v in regs.items():
            uc.reg_write(r, v)
        uc.mem_write(sp, bytes(0x100) if not stack else struct.pack('<%dI' % len(stack), *stack))
        uc.reg_write(UC_ARM_REG_SP, sp)
        uc.reg_write(UC_ARM_REG_LR, END | 1)
        uc.emu_start((BASE + at) | 1, 0, count=3000000)
        return uc.reg_read(UC_ARM_REG_R0)

    # the three things the patch is for

    def dispatch(self, msg):
        """Who gets this message: iAP2ControlSessionHandleMsg from the start of its loop over the handlers."""
        stops = {0x236dc: 'maneuver', 0x23638: 'lanes', 0x147f2: 'unknown', 0x147fe: 'end'}
        row = self.sym['iAP2CtlHandleMsgFuncList'] + 33 * 24
        if self.u32(BASE + row + 4) == 0x4300:
            stops[(self.u32(BASE + row + 16) & ~1) - BASE] = 'availability'
        regs = {UC_ARM_REG_R2: msg, UC_ARM_REG_R4: 44, UC_ARM_REG_R5: 11, UC_ARM_REG_R6: 0, UC_ARM_REG_R7: 33, UC_ARM_REG_R9: 22}
        self.call(0x14760, regs, stops=stops)
        name, a = self.hit
        return name, a[:4] if name not in ('unknown', 'end') else a[2] if name == 'unknown' else None

    def parse(self, fn, data):
        """What a message's handler hands on to the apps: the kind and the bytes."""
        got = []
        self.fake[0x14524] = lambda a: got.append((a[1], bytes(self.uc.mem_read(self.u32(a[4] + 12), self.u32(a[4] + 8))))) or 0
        p = HEAP + 0x200000
        self.uc.mem_write(HEAP, bytes(0x100000))
        self.uc.mem_write(p, data)
        self.call(fn, {UC_ARM_REG_R0: 1, UC_ARM_REG_R1: 2, UC_ARM_REG_R2: p, UC_ARM_REG_R3: len(data)})
        return got

    def request(self, used=(), first=False):
        """The StartRouteGuidanceUpdates message: its number and (item, data), in its order. used: items to ask for as well.
        first: the connection's first packet, which fills the lists (the identification in the car), so not looked at."""
        self.uc.mem_write(HEAP, bytes(0x100000))
        for i in used:
            self.call(self.sym['iAP2ControlRouteSetStartGuidanceUpdateParam'] & ~1, {UC_ARM_REG_R0: 0, UC_ARM_REG_R1: i, UC_ARM_REG_R2: 1})
        ids = HEAP + 0x200000                   # the component ids the library keeps: a vector with 7
        self.uc.mem_write(ids, struct.pack('<I', 7))
        self.uc.mem_write(HEAP + 0x4a630, struct.pack('<II', ids, ids + 4))
        pkt = self.call(self.sym['iAP2ControlRouteStartGuidanceUpdate'] & ~1,
                        {UC_ARM_REG_R0: 1, UC_ARM_REG_R1: 2, UC_ARM_REG_R2: 0, UC_ARM_REG_R3: 0}, (0x5200,))
        if first:
            return None
        b = bytes(self.uc.mem_read(self.u32(pkt + 4), self.u32(pkt + 8)))
        return b[4:6].hex(), items(b[6:])


def items(b):
    out = []
    while b:
        n, i = struct.unpack('>HH', b[:4])
        if not 4 <= n <= len(b):
            raise SystemExit('not a list of items: ' + b.hex())
        out.append((i, b[4:n]))
        b = b[n:]
    return out


def item(i, data=b''):
    return struct.pack('>HH', len(data) + 4, i) + data


def lane(index, status, angles, take=None):
    g = item(0, struct.pack('>H', index)) + item(1, bytes([status]))
    g += b''.join(item(2, struct.pack('>h', a)) for a in angles)
    return item(2, g + (b'' if take is None else item(3, struct.pack('>h', take))))


def handed(*rows):
    """How the library hands a message on: length, count, then (item, type, 1, value) for each"""
    b = b''.join(bytes([i, t]) + struct.pack('<I', 1) + (v if isinstance(v, bytes) else struct.pack('<I', v)) for i, t, v in rows)
    return struct.pack('<II', len(b) + 8, len(rows)) + b


LANE_MSG = (item(0, b'\0\1') + item(1, b'\0\7') + lane(0, 0, [-90]) + lane(1, 2, [0, 45], 45) + lane(2, 1, [90]) +
            item(3, b'use the right lanes\0'))
LANE_OUT = handed((0, 5, 1), (1, 5, 7), (2, 13, handed((0, 5, 0), (1, 8, 0), (2, 5, 65446))),
                  (2, 13, handed((0, 5, 1), (1, 8, 2), (2, 5, 0), (2, 5, 45), (3, 5, 45))),
                  (2, 13, handed((0, 5, 2), (1, 8, 1), (2, 5, 90))), (3, 10, b'use the right lanes\0'))
MANEUVER = (item(0, b'\0\1') + item(1, b'\0\3') + item(2, b'Take the exit\0') + item(3, b'\x17') + item(4, b'Flatbush Ave\0') +
            item(5, b'\0\0\2\0') + item(6, b'0.3\0'))
MANEUVER_OUT = ((0, 5, 1), (1, 5, 3), (2, 10, b'Take the exit\0'), (3, 8, 0x17), (4, 10, b'Flatbush Ave\0'), (5, 6, 512),
                (6, 10, b'0.3\0'))


def main():
    tool, stock = sys.argv[1:3]
    ev = sys.argv[3] if len(sys.argv) > 3 else None
    d = tempfile.mkdtemp()

    # the source: what lanes.S assembles to is what lanes.c writes
    subprocess.check_call(['arm-linux-gnueabihf-as', '-march=armv7-a', '-o', d + '/o', 'lanes.S'], cwd=LANES)
    subprocess.check_call(['arm-linux-gnueabihf-objcopy', '-O', 'binary', d + '/o', d + '/bin'])
    asm, c = open(d + '/bin', 'rb').read(), open(LANES + '/lanes.c').read()
    code = b''.join(bytes(int(x, 16) for x in re.findall(r'0x(..),', re.search(n + r'\[\] = \{(.*?)\n\};', c, re.S).group(1)))
                    for n in ('CODE', 'EXIT'))
    check(asm[0x2e340:] == code, 'lanes.c has the code of lanes.S (%d bytes)' % len(code))
    words = re.findall(r'\{(0x\w+), 0x\w{8}, 0x(\w{8})\}', c)
    check(len(words) == 4 and all(asm[int(a, 16):int(a, 16) + 4][::-1].hex() == w for a, w in words), 'and its four branches')

    def patch(what, src, dst, want=0):
        cmd = [tool, src, dst] if what == 'lanes' else [ev, 'apply', src, dst, 'session']
        return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == want

    built = {}
    for order in (['lanes'], ['ev', 'lanes'], ['lanes', 'ev']) if ev else (['lanes'],):
        src, name = stock, ' then '.join(order)
        for w in order:
            dst = '%s/%s-%d' % (d, name.replace(' ', '-'), len(built) * 2 + (w == order[-1]))
            check(patch(w, src, dst), name + ': ' + w + ' applies')
            src = dst
        check(patch('lanes', src, d + '/again', 10), name + ': a second run leaves it alone')
        built[name] = src
    bad = bytearray(open(stock, 'rb').read())
    bad[0x20000] ^= 1
    open(d + '/bad', 'wb').write(bad)
    check(patch('lanes', d + '/bad', d + '/again', 10), 'another library is left alone')

    old = Lib(stock)
    check(old.dispatch(0x5204) == ('unknown', 0x5204), 'stock: the lanes message has no handler')
    check(old.parse(0x236dc, MANEUVER) == [(0x79, handed(*MANEUVER_OUT))], 'stock: a maneuver is handed on')
    old.request(first=True)
    base = old.request()
    check(base == ('5200', [(0, b'\0\7'), (1, b''), (2, b'')]), 'stock: the request: %s' % (base,))
    link = [11, 22, 33, 44]
    for name, path in built.items():
        lib, has_ev = Lib(path), 'ev' in name
        check(lib.dispatch(0x5204) == ('lanes', link), name + ': 0x5204 goes to the lanes handler')
        check(lib.dispatch(0x5202) == ('maneuver', link), name + ': 0x5202 goes to the maneuver handler')
        check(lib.dispatch(0x4300) == (('availability', link) if has_ev else ('unknown', 0x4300)), name + ': 0x4300')
        check(lib.dispatch(0x5fff) == ('unknown', 0x5fff), name + ': an unknown message is still logged as one')
        check(lib.parse(0x23638, LANE_MSG) == [(0x7a, LANE_OUT)], name + ': the lanes are handed on')
        check(lib.parse(0x236dc, MANEUVER) == [(0x79, handed(*MANEUVER_OUT))], name + ': a maneuver as before')
        check(lib.parse(0x236dc, MANEUVER + item(13, b'11N\0')) == [(0x79, handed(*MANEUVER_OUT, (13, 10, b'11N\0')))],
              name + ': the exit number is handed on')
        lib.request(first=True)
        check(lib.request() == ('5200', base[1] + [(3, b'')]), name + ': the request asks for exit numbers')
        if has_ev:
            check(lib.request((4, 5)) == ('5200', base[1] + [(3, b''), (4, b''), (5, b'')]), name + ': and for 4 and 5')
    print('%d failed' % fails if fails else 'all passed')
    return fails != 0


if __name__ == '__main__':
    sys.exit(main())
