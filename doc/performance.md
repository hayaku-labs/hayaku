# Hayaku performance tuning

This is a short guide with some hints about Hayaku performance tuning. None of
these should come as a surprise, but are easily overlooked.

## Token sequence length should be high

The token sequence length has a big impact on matching speed. It should be as
high as possible. Currently the cut off length is set to 40, as higher doesn't
seem to make much of a difference as most of the `.RULE` files have fewer than
40 words. Also, at some point YARA will start complaining if strings are
becoming too big.

## Unpack data on tmpfs

As the tool has quite some I/O (files will be read multiple times) it makes
sense to unpack data that needs to be scanned on `tmpfs` (with the cache where
results are written to residing on regular disk). To prevent running out of
space (or inodes) it is advised to remove the unpacking directory after
processing all files in it.
