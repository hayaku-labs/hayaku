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

YARA is a rule engine used in malware detection.

# Running the tool

To run the tool a Git checkout of ScanCode Toolkit is needed. The reason the
Git checkout is needed is to determine the Git commit hash of the top level
directory, as this will be stored in every rule, so it is easy to see from
which version of the ScanCode Toolkit rules were used to create the YARA rules.

Furthermore, a few Python dependencies need to be installed:

1. `click`
1. `python-frontmatter`

as well as `yarac` (the YARA compiler), although this is optional.

# Shortcomings and remedies

The approach used in this tool has a few shortcomings, that are better
addressed by ScanCode Toolkit, for example variants of licenses where parts of
the license have been changed that make the meaning of the license very
different (as an example, instead of "you are allowed" writing "you are not
allowed").

## Ignoring the order of tokens

YARA ignores the order in which tokens appear. Currently the rule text is split
and each word is searched separately. This can lead to mismatches or different
matches than what ScanCode Toolkit produces.

This can be remedied by not ignoring the word order, for example by doing a
different tokenization and not splitting on every whitespace characters, but
every second or third word. This might require some extra pre-processing of
files before matching.

Pre-processing could include:

* removing line endings and squashing extra whitespace before matching
* extracting comments from source code files (might require some light parsing
  for different programming languages) and only matching on the comments

or a combination of these things.
