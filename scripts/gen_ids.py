#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""按规律生成候选工号/学号，输出给 account_probe.py 用。

学校工号常见形态：
    20180123        入职年 + 院系/序号
    T2018012        前缀 + 年份 + 序号
    010203          院系码 + 序号
    zhangsan        姓名拼音

用法示例：
    python3 gen_ids.py --pattern "20{yy}{seq:04d}" --year 2015-2024 --seq 1-200 > ids.txt
    python3 gen_ids.py --pattern "T{yy}{seq:03d}" --year 2018-2022 --seq 1-50 > ids.txt
"""

import argparse
import itertools
import string


def parse_range(spec, default):
    if not spec:
        return default
    if "-" in spec:
        a, b = spec.split("-", 1)
        return list(range(int(a), int(b) + 1))
    return [int(x) for x in spec.split(",")]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pattern", required=True,
                    help="模板，支持 {yy} {yyyy} {seq} {seq:04d} {p} {letters}")
    ap.add_argument("--year", default="2015-2024")
    ap.add_argument("--seq", default="1-200")
    ap.add_argument("--seq-pad", type=int, default=0, help="序号补零位数（若模板里没写 :Nd）")
    ap.add_argument("--prefix", default="", help="{p} 的取值，多个用逗号")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()

    years = parse_range(a.year, list(range(2015, 2025)))
    seqs = parse_range(a.seq, list(range(1, 201)))
    prefixes = [x for x in a.prefix.split(",") if x] or [""]

    seen = []
    for y, s, p in itertools.product(years, seqs, prefixes):
        seq_val = str(s).zfill(a.seq_pad) if a.seq_pad else s
        line = (a.pattern
                .replace("{yyyy}", str(y))
                .replace("{yy}", str(y)[-2:])
                .replace("{seq:04d}", str(s).zfill(4))
                .replace("{seq:03d}", str(s).zfill(3))
                .replace("{seq}", str(seq_val))
                .replace("{p}", p))
        if line not in seen:
            seen.append(line)

    text = "\n".join(seen)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print("生成 %d 个，已写入 %s" % (len(seen), a.out))
    else:
        print(text)


if __name__ == "__main__":
    main()
