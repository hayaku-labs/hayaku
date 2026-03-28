# Processing copyright statements

There are a ways to extract and process copyrights:

1. analyse text to try and find valid copyright statements
1. create YARA rules with known valid copyright statements

The first approach is the more generic and likely more complete approach, where
extraction is done by for example regular expressions to find valid copyright
statements and processing them.

The second approach is much quicker and pragmatic, as it focuses on known
authors and copyright holders, but it will miss new copyright statements. If
the goal is to have a quick result that can be updated or refined later by for
example a background job that does a much more thorough job, then this
pragmatic approach could suffice.

There is a tool `copyright_from_scancode.py` that can take a result file from
ScanCode Toolkit, extract the extracted copyright values and create a YARA
file. Currently the tool can only create YARA files for a single PURL, but
in the future it should be possible to give it many ScanCode Toolkit JSON
files and create multiple YARA files with known authors.
