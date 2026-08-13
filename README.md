# Hayaku scanner

This is the Hayaku scanner. Hayaku means "quick" in Japanese and speed is the
focus of this project: scan source code for licenses, copyright, metadata, and
symbols quickly, to assist with integration in CI/CD systems and enable reuse
of results through aggressive caching.

The Hayaku scanner builds on top of existing and well proven technologies:

1. ScanCode Toolkit's extensive collection of license scanning rules
1. YARA as the rule engine
1. `xgettext` and `ctags` for extraction of symbols
1. tree-sitter for parsing file structure

## Motivation

ScanCode Toolkit is a well known scanner for open source license compliance
tasks. It can determine and extract license texts or license references, author
names, copyright holder names, URLs and more.

The authors of ScanCode Toolkit have a completist approach to scanning
licenses, and ScanCode Toolkit extensively tries to find a license. Although
this is fundamentally the correct approach it is not always a practical
approach, because using the extensive approach using partial matching comes at
a cost: license scanning with ScanCode Toolkit can take a long time.

Many users would already be happy if they could do a "quick sweep", where
results might not be 100% accurate, but where a lot of information would be
available very quickly and where a "deep scan" can be performed as a background
job in a CI/CD system (for example).

# QUICK START

1. install Python packages `click`, `packageurl-python`, `Pygments`,
  `python-frontmatter`, `py-tlsh`, `tree-sitter`, `tree-sitter-language-pack`
   and `yara-python` (also see `requirements.txt`)
1. install `ctags` and `xgettext`
1. make a Git clone of scancode-toolkit (for example in `~git/`) and determine
   the Git hash of the latest commit
1. create a directory to store rules (for example `/tmp/rules` )
1. run:

```console
$ python generate_yara_rule.py -i ~/git/scancode-toolkit/src/licensedcode/data/ -o /tmp/rules -g 7dbb3c7ac295a51547735c0107d2252f0dfccaa7 -s 30 -s 40 -t 0
```
or any other token sequence length (a length of 40 is recommended). This will
take a few minutes.

Now the rules have been generated for use with YARA and are available in
`/tmp/rules`. Also generate the copyright/URL/etc. rules as documented in
`rules/README.md`.

1. unpack a copy of BusyBox 1.37.0 in `/tmp`
1. create a directory `/tmp/out`
1. run:

```console
$ python hayaku_scanner.py license-scan -i /tmp/busybox-1.37.0/ -r /tmp/rules/license_rules_40.yarac -m rules/misc.yarac --jobs=8 -o /tmp/out --purl=pkg:sid/busybox.net/busybox@1.37.0
```

or, if running every scan available:

```console
$ python hayaku_scanner.py scan -i /tmp/busybox-1.37.0/ -r /tmp/rules/license_rules_40.yarac -m rules/misc.yarac --jobs=8 -o /tmp/out --purl=pkg:sid/busybox.net/busybox@1.37.0
```

Results will be in the output directory (`/tmp/output`). There are two views of
the data:

1. file level SHA256 to make reuse between packages easier
1. same path as inside the archive that's scanned, in a directory with the
   PURL name

Currently the following data is extracted:

1. metadata (hashes, file size, programming language)
1. license information (licenses, copyright and others are TODO)
1. symbols (function names, variable names, etc.) and strings
1. structural information (one level deep) by parsing files with tree-sitter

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
the YARA rules. Note: the `generate_yara_rule.py` script will not run `git`
to determine the Git revision, so if the Git revision is known it isn't
necessary that a Git checkout of ScanCode Toolkit is used.

Furthermore, a few Python dependencies need to be installed:

1. `click`
1. `packageurl-python`
1. `Pygments`
1. `python-frontmatter`
1. `py-tlsh`
1. `tree-sitter`
1. `tree-sitter-language-pack`
1. `yara-python`

(also see `requirements.txt` for an always up to date list)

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
$ python generate_yara_rule.py -i ~/git/scancode-toolkit/src/licensedcode/data/ -o /tmp/rules -g 316ce597fb5c45becc9a5a6d6fd535924f9640d1 -s 7 -s 14 -s 9
```

would generate sets of rules for token sequence lengths 7, 9 and 14. The
program creates a set of YARA files for every token sequence length.

The input is first cleaned up, meaning excessive whitespace and almost all
punctuation has been removed, plus everything has been converted to lower case
characters. This is similar to what ScanCode Toolkit does.

After generating the rules the program compiles the YARA rule files into a
binary YARA object, making scanning more efficient. Manually compiling rules
is not necessary and entirely optional (but possible).

By default it is assumed that rules come from ScanCode Toolkit, but rules can
also be from another origin (note: `generate_yara_rule.py` assumes a specific
directory structure). This can be recorded by using the `--origin` parameter:

```
$ python generate_yara_rule.py -i ~/git/scancode-toolkit/src/licensedcode/data/ -o /tmp/rules -g 7dbb3c7ac295a51547735c0107d2252f0dfccaa7 -s 7 -s 14 -s 9 --origin="Hayaku"
```

The `--origin` parameter can contain ASCII letters and digits, as well as
spaces, hyphens and underscores, but no other characters.

Merging of rule sets from different origins is currently not yet possible.

## YARA result files locations

At the top level directories `rules` and `licenses` there are YARA files that
include all the other files for each set of YARA files generated. For the above
invocation of the command these files would be:

```
licenses/licenses_14.yara
licenses/licenses_7.yara
licenses/licenses_9.yara
```

and

```
rules/rules_14.yara
rules/rules_7.yara
rules/rules_9.yara
```

When using with YARA or compiling into a binary object the matching rules and
licenses files should be used. To make this easier there is also another set
of files at the top:

```
license_rules_14.yara
license_rules_7.yara
license_rules_9.yara
```

When compiling rules using `yarac` only one of these files should be used. When
loading multiple rule sets (either as source or binary) in a program they
should be loaded in their own namespace (see YARA documentation on how to do
that) as otherwise there will be rule name clashes.

# (optional) Compile YARA rules into a YARA binary rules object

Although the program already saves the compiled rules to an output file they
can also be compiled manually using the `yarac` command. For example:

```console
$ yarac /tmp/rules/license_rules_9.yara /tmp/license_rules_9.yarac
```

This will create a binary file that can be used with YARA:

```console
$ file /tmp/license_rules_9.yarac
/tmp/license_rules_9.yarac: YARA 3.x compiled rule set development version 00
```

# Using the YARA rules

There are several options to use the YARA rules. The first is to use the
`yara` tool itself. For example to scan an unpacked BusyBox 1.37.0 archive
(unpacked in `/tmp`):

```console
$ yara -C /tmp/license_rules_9.yarac -r /tmp/busybox-1.37.0/
```

Reporting of `yara` is very terse, even when using several of the commandline
options. Results are also suboptimal as all preprocessing steps that were
done on the rule creation side are not done by `yara`, meaning classifications
can be wrong, or licenses can be missed. It's better to use the wrapper script
called `hayaku_scanner.py`.

For example:

```console
$ python hayaku_scanner.py license-scan -i /tmp/busybox-1.37.0/ -r /tmp/rules/license_rules_9.yarac --jobs=8 -o /tmp/out
```

# Shortcomings and remedies

The approach used in this tool has a few shortcomings, that are better
addressed by ScanCode Toolkit, for example variants of licenses where parts of
the license have been changed that make the meaning of the license very
different (as an example, instead of "you are allowed" writing "you are not
allowed").

## Fuzzy/partial matching

ScanCode Toolkit allows for fuzzy or partial matches. Some of the rules in
ScanCode Toolkit are therefore a bit sloppy, leaving out things that are deemed
optional or not relevant. Since Hayaku only uses strict matches it means that
these rules cannot be used.

There are a few possible remedies:

1. add all the relevant variants of rules back to ScanCode Toolkit
1. add all the relevant variants of rules to Hayaku
1. fix ScanCode Toolkit to add support for 'optional data', rewrite the rule
   generation scripts (which will require some juggling)
1. update the results in a Hayaku cache with results from a ScanCode Toolkit
   scan. This would require significantly more resources.

## Ignoring the order of tokens

YARA ignores the order in which tokens appear. Currently the rule text is split
into sequences of tokens and each token sequence is searched independently from
other token sequences. Token sequences can be created with different lengths.
The default token sequence length is a single word, which is quite inefficient
and can lead to mismatches or different matches than what ScanCode Toolkit
produces.

This can be remedied by not ignoring the word order, for example by doing a
different tokenization (longer word token sequences) such as splitting on every
fourth or fifth word. This is what the "token sequence" parameter is for. The
challenge is finding the right token sequence length that gives the best
performance and results.

Another step would be to pre-process the input:

* removing punctuation and squashing extra whitespace before matching.
  ScanCode Toolkit [does this][scancode_issue_4843] and the generated version
  of the YARA rules does as well
* extracting comments from source code files (might require some light parsing
  for different programming languages) and only matching on the extracted
  comments. This might not always be useful and would for example miss
  `MODULE_LICENSE()` statements in the Linux kernel.

or a combination of these things.

## Token sequences

License texts and rules are split into token sequences, after being cleaned
up a bit. The default is 1 which means that every word will be a separate
sequence (after filtering very small words). This setting is not an optimal
setting because it will take a lot of time for scanning: the more strings
YARA has to match, the slower it gets, and the bigger the rules get (which
has a performance impact).

Because currently all matches are exact matches the bigger the sequence length,
the faster the program is: the difference between sequence length 9 and 20 can
be a factor 3. The recommendation is to use a token sequence of at least 20,
possibly higher. A not so scientific experiment with a token sequence length of
25 and 40 (and no overlap between the tokens) shows a big performance
difference for a fairly big source code archive:

```
$ find ~/git/glibc/ -type f | grep -v '\.git' | wc -l
20826

$ time python hayaku_scanner.py license-scan -i ~/git/glibc/ -o /tmp/out/ -r /tmp/rules/license_rules_25.yarac -j 8 --purl=pkg:sid/glibc

real	3m15.941s
user	23m9.804s
sys	0m27.169s

$ time python hayaku_scanner.py license-scan -i ~/git/glibc/ -o /tmp/out/ -r /tmp/rules/license_rules_40.yarac -j 8 --purl=pkg:sid/glibc

real	1m53.004s
user	13m17.827s
sys	0m21.314s
```

In this case bigger actually is better. The maximum token sequence length is
40 tokens. This is because for very large token sequences YARA can start to
complain.

By default there is a 1 token overlap between the different strings in the
token sequences. This can be changed when generating the rules. Because
currently all matches are actually exact matches (there is no mechanism to do
partial matches or fuzzy matches) it probably doesn't hurt to have no overlap
at all.

There is one exception where the token sequence might be one word more than the
given token sequence, namely when the token sequence is 0 and the very last
token sequence is a single character. This character will be added to the
previous token sequence, as a YARA rule with a single character can be a big
performance hit.

## Caching data

By default cached data is reused. The current approach is to simply look at the
presence of files, without looking at the contents of the file, such as the
token sequence length, to see if it is the same as the current rule set. At the
moment the best way to remedy this is by deleting the old result files.

# Reporting

Results will be written to an output directory. There are two views of
the data:

1. file level SHA256 to make reuse between packages easier
1. same path as inside the archive that's scanned, in a directory with the
   PURL name to navigate the structure in a more natural way (namely the exact
   same structure as is used for the source code itself). Right now the PURL
   name is mandatory but this might be made optional (but it would be highly
   recommended).

The path names are linked to the file level SHA256 files. This structure
enables a few interesting capabilities:

1. an initial report can be generated with a "quick sweep". The results of the
   quick sweep might be inaccurate, but would allow CI/CD systems to finish
   quickly. In the background a more thorough scanner could run and results
   could be updated, or appended. This enables an even more interesting
   possibility, namely to use different results from different sources
   (scanner, manual review) and choosing based on a policy (prefer manually
   reviewed reports over ScanCode Toolkit over crapshot attempt).
1. the structure maps directly to a webserver or S3 storage, meaning that a
   very simple API to access results can be rolled out very quickly (but it
   will require some system engineering help to properly set up as there will
   be many small files, most of which will seldomly be accessed).


## Differences with ScanCode Toolkit reports

There are some differences with the information that ScanCode Toolkit creates
for each file. Because the data is stored per SHA256 it doesn't make sense to
store information that could differ between different instances in a package.

This does not mean that the information is useless, just that it should not be
stored with the reusable part of the information, but in a different structure
(such as with the PURL) and then the information should later be combined on a
higher level.

The following are not included:

* `path`, `name`, `basename` and `extension`: these likely will be different
  in different packages.
* `date`: the date might be different in different packages.

Not relevant:

* `files_count`
* `dirs_count`
* `size_count`

as these are all specific to directories, which are not scanned and thus
ignored.

Under review are:

* `mime_type`: there is a standard Python module called `mimetypes`. This
  module uses information available on the MIME database installed on the
  local system (`/etc/mime.types` or similar). This means that the tool can
  produce different results on machines with a different MIME database
  installed.
* `file_type`: there are various Python modules that can use the so called
  "magic database". Like the MIME type these tend to depend on the locally
  installed magic database that could differ per installation, meaning
  different results per scan could be returned.
* `programming language`: ScanCode's documentation says that detection is
  based on file name extension but it seems that this is old information and
  an actual parser is used to determine the programming language. As the
  extension is inaccurate (see above) then it will not be included if the
  determination is made by looking at only the extension of the file.

Also:

* `is_binary`
* `is_text`
* `is_archive`
* `is_media`
* `is_source`
* `is_script`
* `percentage_of_license_text`

need further investigation.

Added:

* `scancode`: the Git revision of the version of ScanCode Toolkit the rules were
  extracted from. This is the same value that is passed to
  `generate_yara_rule.py`.
* `token_sequence`: the token sequence length used during matching. This value
  is included for debugging of results, or for verifying if results should be
  reused or invalidated.
* `token_overlap`: the token sequence overlap used during matching. This value
  is included for debugging of reults, or for verifying if results should be
  reused or invalidated.
* `tool versions`: this is a list of tool/version combinations to make
  debugging easier.

Different:

* `matched_length`: this is the number of words that is matched. It seems that
  in ScanCode Toolkit some filtering is taking place and word count isn't the
  exact same.

## License detections for referenced files

A very important distinction is that license detections do not include the
license detections of referenced files. This is for a very specific reason:
referenced file names are specific for a context, meaning the collection of
files, or a package. A file might be used in different contexts, where the
referenced file names might not be the same. This would make scanning
non-deterministic, and it would make reuse impossible. Instead, the
dereferencing should be done at a higher level. This would always allow reuse,
as instead of tying it to the license definition of a referenced file, all that
is recorded is "has a reference to a specific file named <...>". The reporting
tool would take this information, check if there is a file with the same name
as the referenced name, fetches the license information for that file and
integrate the license information of the file and of all the referenced files.

# Performance testing

To find rules that are not performing well, or files that are problematic,
the Hayaku scanner can be run with the `-v` flag, which will print some simple
statistics about which file was scanned, whether or not there was a match and
how long processing a single file took, for example:

```
$ python hayaku_scanner.py license-scan -i ~/git/glibc -r /tmp/rules/license_rules_24.yarac --jobs=8 -o /tmp/out --purl=pkg:sid/glibc --verbose > /tmp/glibc-stats
```

The file `/tmp/glibc-stats` can then be searched using a few simple shell
commands:

```
$ grep duration /tmp/glibc-stats  | sort | tail
```

which will print the files that took the longest time to process:

```
0:00:01.391387 Scan duration /home/armijn/git/glibc/math/libm-test-compat_fromfp.inc
0:00:01.395227 Scan duration /home/armijn/git/glibc/math/libm-test-compat_fromfpx.inc
0:00:01.558729 Scan duration /home/armijn/git/glibc/math/libm-test-fromfp.inc
0:00:01.589146 Scan duration /home/armijn/git/glibc/math/libm-test-fromfpx.inc
0:00:01.782884 Scan duration /home/armijn/git/glibc/localedata/locales/iso14651_t1_common
0:00:01.977382 Scan duration /home/armijn/git/glibc/math/auto-libm-test-out-pow
0:00:02.182916 Scan duration /home/armijn/git/glibc/ChangeLog.old/ChangeLog.19
0:00:02.323761 Scan duration /home/armijn/git/glibc/ChangeLog.old/ChangeLog.23
0:00:05.165736 Scan duration /home/armijn/git/glibc/ChangeLog.old/ChangeLog.18
0:00:16.762826 Scan duration /home/armijn/git/glibc/.git/objects/pack/pack-e3a4b4ba7f753fc6f8b208af61d6545261583569.pack
```

[yara]:https://virustotal.github.io/yara/
[scancode_issue_4843]:https://github.com/aboutcode-org/scancode-toolkit/issues/4843
