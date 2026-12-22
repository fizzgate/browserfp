"""bun 1.5.0 指纹锁:pq3 系列 profile 的 sigalgs / ALPN / JA4 必须钉死在实采值上。

背景:bun 1.5.0 起 us_ssl_ctx_set_verify_signature_algorithms() 在原 11 条 sigalgs **前面**
新增 3 条 ML-DSA(ML_DSA_65 0x0905 / ML_DSA_87 0x0906 / ML_DSA_44 0x0904),共 14 条;其余
(cipher/groups/key_share)全同 pq2。sigalgs 14 条对**全部** 1.5.0 build 通用(sdk+axios)。

⚠ axios(node:https)的 ALPN 在 1.5.0 **内部按 build rev 分裂**(实采,以实采为准):
  · c7e9f9674 (CC 2.1.347 / 2.1.351)、cd3cb0e90 (CC 2.1.352):axios **无 ALPN**,
    JA4=t13d181000_5d04281c6031_be631e386201 → profile bun:nhttps-tls13-pq3
  · 6a65ecb61 (CC 2.1.353):axios **带 ALPN(0x10=http/1.1)**,扩展数 10→11,
    JA4=t13d1811h1_5d04281c6031_be631e386201 → profile bun:nhttps-tls13-pq3a
  sdk(fetch)三 rev 完全一致,JA4=t13d1713h1_…_cede769a2fb3 → bun:sdk-tls13-pq3(不分)。
源码旁证:bun-v1.5.0 packages/bun-usockets/src/crypto/openssl.cpp:1447 algorithms[] 前三项
SSL_SIGN_ML_DSA_65/87/44(sigalgs 这条源码+实采双证);ALPN 这位源码无法佐证(node:https 默认
ALPN 块在 1.4.5 即存在却不上线),纯以实采为准。

本测用 csrc/buildcli(从 profile 造 ClientHello)+ csrc/ja4cli(算 JA4)锁:
  1. 三档的 signature_algorithms 都是实采的 14 条(逐字节)。
  2. 三档 JA4 == 实采值。
  3. sdk-pq3 相对 sdk-pq2 只差 sigalgs(cipher/groups/其余扩展体逐字节相同)。
  4. nhttps-pq3(无 ALPN)相对 nhttps-pq2:只差 sigalgs(都无 ALPN)。
  5. nhttps-pq3a(带 ALPN)相对 nhttps-pq3:只多一个 ALPN(0x10)扩展。

跑:python -m spec.test_bun150   (需先 make -C csrc)
"""

import os
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CSRC = os.path.join(HERE, "..", "csrc")

EXP_SIGALGS_PQ3 = [0x0905, 0x0906, 0x0904,
                   0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501,
                   0x0806, 0x0601, 0x0807, 0x0603, 0x0201]        # 14 条,bun 1.5.0 实采
EXP_SIGALGS_PQ2 = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501,
                   0x0806, 0x0601, 0x0807, 0x0603, 0x0201]        # 11 条,bun 1.4.4-1.4.6
EXP_JA4_SDK_PQ3 = "t13d1713h1_5b57614c22b0_cede769a2fb3"          # fetch,全 1.5.0 通用
EXP_JA4_AXIOS_PQ3 = "t13d181000_5d04281c6031_be631e386201"        # node:https 无 ALPN(347/351/352)
EXP_JA4_AXIOS_PQ3A = "t13d1811h1_5d04281c6031_be631e386201"       # node:https 带 ALPN(353)
ALPN_EXT = 0x10
ALPN_BODY = bytes.fromhex("000908687474702f312e31")               # http/1.1

fails = 0


def ok(name, cond, got=None, want=None):
    global fails
    if cond:
        print("  ✓ " + name)
    else:
        fails += 1
        print("  ✗ %s\n      got=%s\n      want=%s" % (name, got, want))


def build(profile_id):
    out = subprocess.run([os.path.join(CSRC, "buildcli")], input="=" + profile_id + "\n",
                         capture_output=True, text=True).stdout.strip()
    if not out or out == "-":
        raise SystemExit("buildcli 造不出 %s —— 先 make -C csrc" % profile_id)
    return bytes.fromhex(out)


def ja4(ch_bytes):
    out = subprocess.run([os.path.join(CSRC, "ja4cli")], input=ch_bytes.hex() + "\n",
                         capture_output=True, text=True).stdout.strip()
    return out.split()[0] if out else ""


def parse(rec):
    b = rec[5:]
    assert b[0] == 0x01
    i = 4 + 2 + 32
    sidlen = b[i]; i += 1 + sidlen
    cslen = struct.unpack_from(">H", b, i)[0]; cs = b[i + 2:i + 2 + cslen]; i += 2 + cslen
    cl = b[i]; i += 1 + cl
    extot = struct.unpack_from(">H", b, i)[0]; i += 2; end = i + extot
    exts = []
    bodies = {}
    while i < end:
        et = struct.unpack_from(">H", b, i)[0]; el = struct.unpack_from(">H", b, i + 2)[0]
        bodies[et] = b[i + 4:i + 4 + el]; exts.append(et); i += 4 + el
    return cs, exts, bodies


def sigalgs(ext13):
    ln = struct.unpack_from(">H", ext13, 0)[0]
    return [struct.unpack_from(">H", ext13, 2 + k)[0] for k in range(0, ln, 2)]


def main():
    # 1 & 2:三档的 sigalgs(14)与 JA4 == 实采
    for pid, exp_ja4 in (("bun:sdk-tls13-pq3", EXP_JA4_SDK_PQ3),
                         ("bun:nhttps-tls13-pq3", EXP_JA4_AXIOS_PQ3),
                         ("bun:nhttps-tls13-pq3a", EXP_JA4_AXIOS_PQ3A)):
        ch = build(pid)
        _, _, bodies = parse(ch)
        got_sa = sigalgs(bodies[0x0d])
        ok("%s sigalgs == 实采(14)" % pid, got_sa == EXP_SIGALGS_PQ3,
           [hex(x) for x in got_sa], [hex(x) for x in EXP_SIGALGS_PQ3])
        got_ja4 = ja4(ch)
        ok("%s JA4 == 实采" % pid, got_ja4 == exp_ja4, got_ja4, exp_ja4)

    # 3:sdk-pq3 相对 sdk-pq2 只差 sigalgs
    cs3, ex3, em3 = parse(build("bun:sdk-tls13-pq3"))
    cs2, ex2, em2 = parse(build("bun:sdk-tls13-pq2"))
    ok("sdk pq3 cipher == pq2", cs3 == cs2)
    ok("sdk pq3 扩展序 == pq2", ex3 == ex2, [hex(x) for x in ex3], [hex(x) for x in ex2])
    ok("sdk pq3 groups(0x0a) == pq2", em3.get(0x0a) == em2.get(0x0a))
    other = [hex(k) for k in em3 if k != 0x0d and k in em2 and em3[k] != em2[k]]
    ok("sdk pq3 除 sigalgs 外扩展体 == pq2", not other, other, "[]")
    ok("sdk pq3 sigalgs != pq2(确有变)", em3.get(0x0d) != em2.get(0x0d))

    # 4:nhttps-pq3(无 ALPN)相对 nhttps-pq2:只差 sigalgs,两者都无 ALPN(实采 347/351/352)
    acs3, aex3, aem3 = parse(build("bun:nhttps-tls13-pq3"))
    acs2, aex2, aem2 = parse(build("bun:nhttps-tls13-pq2"))
    ok("axios pq3 cipher == pq2", acs3 == acs2)
    ok("axios pq2 无 ALPN", ALPN_EXT not in aex2)
    ok("axios pq3 无 ALPN(347/351/352 实采)", ALPN_EXT not in aex3, [hex(x) for x in aex3], None)
    ok("axios pq3 扩展序 == pq2(都无 ALPN)", aex3 == aex2,
       [hex(x) for x in aex3], [hex(x) for x in aex2])
    ok("axios pq3 sigalgs(14) == sdk pq3", sigalgs(aem3[0x0d]) == EXP_SIGALGS_PQ3)
    ok("axios pq3 除 sigalgs 外扩展体 == pq2",
       not [hex(k) for k in aem3 if k != 0x0d and k in aem2 and aem3[k] != aem2[k]])

    # 5:nhttps-pq3a(带 ALPN)相对 nhttps-pq3:只多一个 ALPN(0x10),sigalgs 相同(353 实采)
    bcs, bex, bem = parse(build("bun:nhttps-tls13-pq3a"))
    ok("axios pq3a cipher == pq3", bcs == acs3)
    ok("axios pq3a 带 ALPN(0x10)", ALPN_EXT in bex)
    ok("axios pq3a ALPN body == http/1.1", bem.get(ALPN_EXT) == ALPN_BODY,
       (bem.get(ALPN_EXT) or b"").hex(), ALPN_BODY.hex())
    ok("axios pq3a 扩展序 = pq3 在 0x23 后插 0x10",
       bex == [0, 23, 65281, 10, 11, 35, 16, 13, 51, 45, 43],
       [hex(x) for x in bex], None)
    ok("axios pq3a 去掉 ALPN 后扩展序 == pq3",
       [x for x in bex if x != ALPN_EXT] == aex3)
    ok("axios pq3a sigalgs == pq3(都 14,ALPN 不动 sigalgs)",
       sigalgs(bem[0x0d]) == sigalgs(aem3[0x0d]))

    print("\nbun150 golden: %s" % ("ALL PASS" if fails == 0 else ("%d FAILED" % fails)))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
