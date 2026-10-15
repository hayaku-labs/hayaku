# YARA

[YARA-X][yara-x] is a rule engine used in malware detection. It has become an
industry standard and nearly every malware detection tool can use YARA rules.
Although primarily used for binary files YARA-X can also be used for checking
text files quite effectively. YARA rules can be generated from ScanCode Toolkit
rule files with different levels of fidelity. Tuning the fidelity knob is
something that ScanCode Toolkit doesn't offer, but with YARA rule files can be
generated from "very certain" to "crapshot".

Currently Hayaki generates rules that are "very certain".

# Generate YARA rules

First, a few Python dependencies need to be installed:

1. `click`
1. `python-frontmatter`
1. `yara-x`

(also see `requirements.txt` for an always up to date list or use Nix)

Rules are generated using the `generate_yara_rule.py` script. This script takes
a few parameters, including a Git commit hash, which will be stored in every
rule, so it is easy to see from which version of the ScanCode Toolkit rules
were used to create the YARA rules.

The easiest to determine this is to use a Git checkout of ScanCode Toolkit and
run the following command in the root of the Git checkout:

```
$ git log HEAD -n 1 --pretty='format:%H'
```

Then the `generate_yara_rule.py` can be run as follows:

```console
$ python generate_yara_rule.py -i /path/to/licensedcode/data/ -o /path/to/output -g <git-hash> -s <token sequence length>
```

for example:

```console
$ python generate_yara_rule.py -i ~/git/scancode-toolkit/src/licensedcode/data/ -o /tmp/rules -g 316ce597fb5c45becc9a5a6d6fd535924f9640d1 -s 7
```

This creates a set of license files from the ScanCode Toolkit rule files. The
rule files are parsed, and the contents are translated into YARA rule files.
The Git hash will be stored in abbreviated form in the license and rule
metadata that are stored with the YARA rules so it is easier to find from which
version of ScanCode Toolkit the rules are.

As an example, using a token sequence size of 7 and a token overlap of 1 (the
default) `gpl_226.RULE` will be turned from:

```
---
license_expression: gpl-1.0-plus
is_license_notice: yes
relevance: 100
---

is free software you can redistribute it and or modify it under the terms of
the {{GNU General Public License}}
```

into:

```
rule rule_gpl_226: scancode from_rule
{
    meta:
        original = "gpl_226"
        origin = "ScanCode Toolkit"
        overlap = 1
        sequence = 7
        size = 107
        words = 20

    strings:

        $required1 = "gnu general public license" fullword
        $string1 = "is free software you can redistribute it" fullword
        $string2 = "it and or modify it under the" fullword
        $string3 = "the terms of the gnu general public" fullword
        $string4 = "public license" fullword

    condition:
        filesize >= 107 and
        all of ($required*) and all of ($string*)
}
```

The "required phrases" from the ScanCode Toolkit rule become required strings
that are matched first by YARA, and then all of the other strings are matched.
The token sequence parameter determines the length of the sequences. In the
above example the sequence length is `7`, meaning that each sequence has 7
words, apart from the last sequence. The first word of each token sequence
(except the first one) overlaps with the last word of the previous token
sequence. The token overlap can be configured using the `-t` parameter. The
default is 1 token overlap, but in the future this might be reduced to 0.

The minimum token sequence length is 1, meaning a single token per
sequence, although this sequence length should not be used as it makes
detection slower and more inaccurate. If a token sequence length of 1 is used
very small tokens (length 1) will be removed from the content first.

The program can take multiple token sequence lengths as a parameter, for
example:

```console
$ python generate_yara_rule.py -i ~/git/scancode-toolkit/src/licensedcode/data/ -o /tmp/rules -g 316ce597fb5c45becc9a5a6d6fd535924f9640d1 -s 7 -s 14 -s 40
```

would generate sets of rules for token sequence lengths 7, 14 and 40. The
program creates a set of YARA files for every token sequence length.
Experience shows that a token sequence length of 40 and a sequence overlap of
0 seems to be the sweet spot regarding accuracy and speed.

Before the rule is generated the contents are first cleaned up, meaning
excessive whitespace and almost all punctuation will be removed, plus
everything will be converted to lower case characters. This is similar to what
ScanCode Toolkit does during scanning, and it seems to be a sound approach.

After generating the rules the program compiles the YARA rule files into a
binary YARA object, making scanning more efficient. Manually compiling rules
is not necessary and entirely optional (but possible).

By default it is assumed that rules come from ScanCode Toolkit, but rules can
also be from another origin (note: `generate_yara_rule.py` assumes a specific
directory structure). This can be recorded by using the `--origin` parameter:

```
$ python generate_yara_rule.py -i ~/git/scancode-toolkit/src/licensedcode/data/ -o /tmp/rules -g 7dbb3c7ac295a51547735c0107d2252f0dfccaa7 -s 7 -s 14 -s 40 --origin="Hayaku"
```

The `--origin` parameter can contain ASCII letters and digits, as well as
spaces, hyphens and underscores, but no other characters.

Merging of rule sets from different origins is currently not yet possible but
will be added in the (near) future.

## YARA result files locations

At the top level directories `rules` and `licenses` there are YARA files that
include all the other files for each set of YARA files generated. For the above
invocation of the command these files would be:

```
licenses/licenses_14.yara
licenses/licenses_40.yara
licenses/licenses_7.yara
```

and

```
rules/rules_14.yara
rules/rules_40.yara
rules/rules_7.yara
```

When using with YARA or compiling into a binary object the matching rules and
licenses files should be used. To make this easier there is also another set
of files at the top:

```
license_rules_14.yara
license_rules_40.yara
license_rules_7.yara
```

When compiling rules using `yr compile` only one of these files should be used.
When loading multiple rule sets (either as source or binary) in a program they
should be loaded in their own namespace (see YARA documentation on how to do
that) as otherwise there will be rule name clashes.

# (optional) Compile YARA rules into a YARA binary rules object

Although the program already saves the compiled rules to an output file they
can also be compiled manually using the `yr compile` command. For example:

```console
$ yr compile --include-dir=/tmp/rules /tmp/rules/license_rules_40.yara -o /tmp/license_rules_40.yarac
```

This will create a binary file that can be used with YARA:

```console
$ file /tmp/license_rules_40.yarac
/tmp/license_rules_40.yarac: YARA 3.x compiled rule set created with version 3.3.0
```

# Using the YARA rules

There are several options to use the YARA rules. The first is to use the
`yr` tool itself. For example to scan an unpacked BusyBox 1.37.0 archive
(unpacked in `/tmp`):

```console
$ yr scan -r -C /tmp/license_rules_40.yarac /tmp/busybox-1.37.0/
```

Reporting of `yr scan` is very terse, even when using several of the
commandline options. Results are also suboptimal as all preprocessing steps
that were done on the rule creation side are not done by `yr scan`, meaning
classifications can be wrong, or licenses can be missed. It's better to use the
wrapper script called `hayaku_scanner.py`.

For example:

```console
$ python hayaku_scanner.py license-scan -i /tmp/busybox-1.37.0/ -r /tmp/rules/license_rules_40.yarac --jobs=8 -o /tmp/out
```

[yara-x]:https://virustotal.github.io/yara-x/
