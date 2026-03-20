# Translating ScanCode Toolkit rules to YARA rules

ScanCode Toolkit is a well known scanner for open source license compliance
tasks. It can determine and extract license texts or license references, author
names, copyright holder names, URLs and more.

The authors of ScanCode Toolkit have a completist approach to scanning
licenses, where the tool extensively tries to find a license. Although this is
fundamentally the correct approach it is not always a practical approach,
because using the extensive approach comes at a cost: license scanning with
ScanCode Toolkit can take a long time.

Many users would already be happy if they could do a "quick sweep", where
results might not be 100% accurate, but where a lot of information would be
available very quickly and where a "deep scan" can be performed as a background
job in a CI/CD system (for example).

# YARA

[YARA][yara] is a rule engine used in malware detection. It has become an
industry standard and nearly every malware detection tool can use YARA rules.
Although primarily used for binary files it can also be used for checking text
files. YARA rules can be generated from ScanCode Toolkit rule files with
different levels of fidelity. Tuning the fidelity knob is something that
ScanCode Toolkit doesn't offer, but with YARA rule files can be generated from
"very certain" to "crapshot".

# Generate YARA rules

To run `generate_yara_rule.py` a Git checkout of ScanCode Toolkit is needed.
The reason the Git checkout is needed is to determine the Git commit hash of
the top level directory, as this will be stored in every rule, so it is easy
to see from which version of the ScanCode Toolkit rules were used to create
the YARA rules.

Furthermore, a few Python dependencies need to be installed:

1. `click`
1. `python-frontmatter`

as well as `yarac` (the YARA compiler) to compile the rules into a binary
rule set that YARA can use, making, although this is entirely optional
(recommended though).

```console
$ python generate_yara_rule.py -i /path/to/licensedcode/data/ -o /path/to/output -g <git-hash> -s <token sequence length>
```

for example:

```console
$ python generate_yara_rule.py -i ~/git/scancode-toolkit/src/licensedcode/data/ -o /tmp/rules -g 316ce597fb5c45becc9a5a6d6fd535924f9640d1 -s 7
```

This creates a set of license files from the ScanCode Toolkit rule files. The
rule files are parsed, and the contents are translated into YARA rule files.
The Git hash will be stored in the YARA rule files in abbreviated form so it is
easier to find from which version of ScanCode Toolkit the rules are.

As an example, `gpl_226.RULE` will be turned from:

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
rule _gpl_226: license
{
    meta:
        expression = "gpl-1.0-plus"
        git = "316ce597fb"
        original = "gpl_226"

    strings:

        $required1 = "GNU General Public License" fullword
        $string1 = "Public License" fullword
        $string2 = "is free software you can redistribute it" fullword
        $string3 = "it and or modify it under the" fullword
        $string4 = "the terms of the GNU General Public" fullword

    condition:
        all of ($required*) and all of ($string*)
}
```

The "required phrases" from the ScanCode Toolkit rule become required strings
that are matched first by YARA, and then all of the other strings are matched.
The token sequence parameter determines the length of the sequences. In the
above example the sequence length is `7`, meaning that each sequence has 7
words, apart from the last sequence. The first word of each token sequence
(except the first one) overlaps with the last word of the previous token
sequence. The minimum token sequence length is 1, meaning a single token per
sequence, although this sequence length should not be used as it makes
detection slower and more inaccurate. If a token sequence length of 1 is used
very small tokens (length 1) will be removed from the content first.

The program can take multiple token sequence lengths as a parameter, for
example:

```console
$ python generate_yara_rule.py -i ~/git/scancode-toolkit/src/licensedcode/data/ -o /tmp/rules -g 316ce597fb5c45becc9a5a6d6fd535924f9640d1 -s 7 -s 14 -s 9
```

would generate sets of rules for token sequence lenghts 7, 9 and 14.

# Compile YARA rules into a YARA binary rules object

Using the `yarac` command the YARA rule files can be compiled into a binary
YARA object, making it more efficient. For example:

```console
$ yarac /tmp/rules/rules/normal/9/*.yara /tmp/rules/rules.yarac
$ yarac /tmp/rules/licenses/normal/9/*.yara /tmp/rules/licenses.yarac
```

Please note: the Linux shell only allows a maximum number of parameters,
so you could run into the following error:

```console
bash: /usr/bin/yarac: Argument list too long
```

This is a limitation of `bash`, not of `yarac`. A workaround is to create
multiple sets of binary YARA files.

# Shortcomings and remedies

The approach used in this tool has a few shortcomings, that are better
addressed by ScanCode Toolkit, for example variants of licenses where parts of
the license have been changed that make the meaning of the license very
different (as an example, instead of "you are allowed" writing "you are not
allowed").

## Ignoring the order of tokens

YARA ignores the order in which tokens appear. Currently the rule text is split
into sequences of tokens and each token sequence is searched independently from
other token sequences. Token sequences can be created with different lengths.
The default token sequence length is a single word, which is quite inefficient
and can lead to mismatches or different matches than what ScanCode Toolkit
produces.

This can be remedied by not ignoring the word order, for example by doing a
different tokenization (longer word token sequences) such as splitting on every
fourth or fifth word.

Another step would be to pre-process the input:

* removing punctuation and squashing extra whitespace before matching
  (ScanCode Toolkit already [seems to be doing this][scancode_issue_4843])
* extracting comments from source code files (might require some light parsing
  for different programming languages) and only matching on the extracted
  comments

or a combination of these things.

[yara]:https://virustotal.github.io/yara/
[scancode_issue_4843]:https://github.com/aboutcode-org/scancode-toolkit/issues/4843
