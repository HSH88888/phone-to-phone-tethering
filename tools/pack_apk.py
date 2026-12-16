#!/usr/bin/env python3
"""aapt2 가 만든 base.apk 에 classes.dex 와 libusbnet.so 를 넣는다.

    pack_apk.py <base.apk> <classes.dex> <libusbnet.so> <out.apk>
"""
import sys
import zipfile

STAMP = (2026, 12, 14, 0, 0, 0)
LIB = "lib/arm64-v8a/libusbnet.so"


def main():
    if len(sys.argv) != 5:
        print("usage: pack_apk.py <base.apk> <classes.dex> <lib.so> <out.apk>")
        return 2
    base, dex, so, out = sys.argv[1:]

    src = zipfile.ZipFile(base)
    dst = zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED)
    for info in src.infolist():
        data = src.read(info.filename)
        zi = zipfile.ZipInfo(info.filename, date_time=STAMP)
        zi.compress_type = (
            zipfile.ZIP_STORED if info.filename == "resources.arsc" else zipfile.ZIP_DEFLATED
        )
        dst.writestr(zi, data)
    src.close()

    zi = zipfile.ZipInfo("classes.dex", date_time=STAMP)
    zi.compress_type = zipfile.ZIP_DEFLATED
    with open(dex, "rb") as f:
        dst.writestr(zi, f.read())

    zi = zipfile.ZipInfo(LIB, date_time=STAMP)
    zi.compress_type = zipfile.ZIP_DEFLATED
    with open(so, "rb") as f:
        dst.writestr(zi, f.read())

    dst.close()
    print("packed", out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
