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

# Shortcomings

The approach used in this tool has a few shortcomings, that are better
addressed by ScanCode Toolkit, for example variants of licenses where parts of
the license have been changed that make the meaning of the license very
different (as an example, instead of "you are allowed" writing "you are not
allowed").
