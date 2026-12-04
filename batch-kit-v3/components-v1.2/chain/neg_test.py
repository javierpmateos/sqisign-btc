# negative control: corrupt one coordinate of Q1[4] in lanes 3 and 13; the 8-lane checks must flag exactly those lanes
import struct, shutil
shutil.copy("chain_in.bin", "chain_in.good")
b = bytearray(open("chain_in.bin", "rb").read()); RECB = 12 * 8 * 7 * 8
for r in (3, 13):
    off = 8 + r * RECB + (4 * 8 + 2) * 56      # Q1[4], y.re
    v = struct.unpack_from("<Q", b, off)[0]; struct.pack_into("<Q", b, off, v ^ 1)
open("chain_in.bin", "wb").write(b)
