# Hayaku notes

This document contains various notes and brain dumps about things related to
Hayaku, such as failed experiments, with reasoning.

## Use xxhash for extra performance in delta scanning

When delta scanning large archives, such as the Linux kernel, quite a bit of
time is spent computing checksums to see if files are identical or have already
been scanned and can be skipped. By default Hayaku uses SHA256, which works
fine, but can hurt if there are many files.

Taking Linux 7.2.6 (files of interest: 94,858) as an example a first run, not
using caching using SHA256:

```
$ time python hayaku_scanner.py license-scan -j 8 -i /tmp/linux-7.2.6/ -o /tmp/out -r /tmp/rules/license_rules_40.yarac -m rules/misc_rules.yarac --purl=pkg:bla/bla --no-cache

real	7m54.359s
user	0m12.508s
sys	0m3.630s
```

When using the cache, without changing any of the data:

```
$ time python hayaku_scanner.py license-scan -j 8 -i /tmp/linux-7.2.6/ -o /tmp/out -r /tmp/rules/license_rules_40.yarac -m rules/misc_rules.yarac --purl=pkg:bla/bla

real	0m27.554s
user	0m10.243s
sys	0m2.071s
```

Around half a minute is spent on computing SHA256 checksums of files just to
then conclude that the files already have results associated with them. A
logical conclusion would be to replace SHA256 with a faster hashing mechanism.
[xxHash][xxhash] is a hashing algorithm that is not cryptographic, but is
designed for speed, and is used for things like detecting duplicate files,
which matches the Hayaku use case.

When replacing SHA256 with xxhash (128 bit), not using cached data:

```
$ time python hayaku_scanner.py license-scan -j 8 -i /tmp/linux-7.2.6/ -o /tmp/out -r /tmp/rules/license_rules_40.yarac -m rules/misc_rules.yarac --purl=pkg:bla/bla --no-cache 

real	7m52.881s
user	0m13.051s
sys	0m3.618s
```

Then rerunning with the cache:

```
$ time python hayaku_scanner.py license-scan -j 8 -i /tmp/linux-7.2.6/ -o /tmp/out -r /tmp/rules/license_rules_40.yarac -m rules/misc_rules.yarac --purl=pkg:bla/bla

real	0m26.499s
user	0m10.073s
sys	0m2.032s
```

The difference with SHA256 seems to be mininmal. Perhaps this is because of
overhead in Hayaku (with `multiprocessing`) or other infrastructure bits, or
because there is no GPU support on the particular machine where this test was
run.

[xxhash]:https://xxhash.com/
