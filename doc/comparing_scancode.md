# Comparing ScanCode Toolkit results with Hayaku results

To validate if Hayaku gives similar results as ScanCode Toolkit results can be
compared with results of ScanCode Toolkit.

It is important that ScanCode Toolkit has been run with the appropriate
options, namely: `-eluci` (email, license, URL, copyright, info), for example:

```
$ ./scancode -eluci -n 8 --json-pp=/tmp/busybox-1.34.1.json /tmp/busybox-1.34.1/
```

When comparing the paths in the ScanCode Toolkit results and the relative paths
in the Hayaku result directory should match. This might require some fiddling.
