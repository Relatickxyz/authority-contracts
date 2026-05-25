#!/usr/bin/env python3
# -*- coding: utf-8 -*

import os, re
import urllib.request
from tempfile import NamedTemporaryFile

kexs = [
        'X25519MLKEM768',
        'mlkem1024',
##### OQS_TEMPLATE_FRAGMENT_LIST_KEMS_START
        'bikel3',
        'p384_bikel3',
        'bikel5',
        'p521_bikel5',
        'efrodo1344aes',
        'p521_efrodo1344aes',
        'efrodo1344shake',
        'p521_efrodo1344shake',
        'efrodo640aes',
        'p256_efrodo640aes',
        'x25519_efrodo640aes',
        'efrodo640shake',
        'p256_efrodo640shake',
        'x25519_efrodo640shake',
        'efrodo976aes',
        'p384_efrodo976aes',
        'efrodo976shake',
        'p384_efrodo976shake',
        'frodo1344aes',
        'p521_frodo1344aes',
        'frodo1344shake',
        'p521_frodo1344shake',
        'frodo640aes',
        'p256_frodo640aes',
        'x25519_frodo640aes',
        'frodo640shake',
        'p256_frodo640shake',
        'x25519_frodo640shake',
        'frodo976aes',
        'p384_frodo976aes',
        'frodo976shake',
        'p384_frodo976shake',
        'mlkem512',
        'p256_mlkem512',
##### OQS_TEMPLATE_FRAGMENT_LIST_KEMS_END
]

sigs = [
        'mldsa44',
        'mldsa65',
        'mldsa87',
##### OQS_TEMPLATE_FRAGMENT_LIST_ALL_SIGS_START
        'CROSSrsdp128balanced',
        'OV_Ip_pkc',
        'OV_Ip_pkc_skc',
        'falcon1024',
        'falcon512',
        'rsa3072_falcon512',
        'falconpadded1024',
        'falconpadded512',
        'mayo1',
        'mayo2',
        'mayo3',
        'mayo5',
        'p256_mayo2',
        'p384_mayo3',
        'p521_mayo5',
        'snova2454',
        'snova2454esk',
        'snova37172',
        'snova2455',
        'snova2965',
        'slhdsasha2128s',
        'slhdsasha2128f',
        'slhdsasha2192s',
        'slhdsasha2192f',
        'slhdsasha2256s',
        'slhdsasha2256f',
        'slhdsashake128s',
        'slhdsashake128f',
        'slhdsashake192s',
        'slhdsashake192f',
        'slhdsashake256s',
        'slhdsashake256f',
##### OQS_TEMPLATE_FRAGMENT_LIST_ALL_SIGS_END
]

rootCert = NamedTemporaryFile().name + ".pem"
urllib.request.urlretrieve("https://test.openquantumsafe.org/CA.crt", rootCert)

linePattern = re.compile(r'<tr>(.*?)</tr>', re.DOTALL)
cellPattern = re.compile(r'<td>(.*?)</td>', re.DOTALL)

with urllib.request.urlopen("https://test.openquantumsafe.org/") as response:
    htmlContent = response.read().decode('utf-8')

lineMatches = linePattern.findall(htmlContent)

errorPorts = []

for lines in lineMatches:
    cellMatches = cellPattern.findall(lines)
    if len(cellMatches) > 2 and cellMatches[0] in sigs and cellMatches[1] in kexs:
        cellMatches[1] = "MLKEM1024" if cellMatches[1] == "mlkem1024" else cellMatches[1]
        if os.system("../build/bssl client -sigalgs " + cellMatches[0] + " -root-certs " + rootCert + " -min-version tls1.3 -curves " + cellMatches[1] + " -connect test.openquantumsafe.org:" + cellMatches[2] + " </dev/null") != 0:
            errorPorts.append(cellMatches[2])

os.unlink(rootCert)

if len(errorPorts) > 0:
    print("Following ports are NOT working: ")
    for errorPort in errorPorts:
        print("test.openquantumsafe.org:" + errorPort)
    raise SystemExit(1)
