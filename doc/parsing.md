# Parsing with tree-sitter

The `parse-files` subcommand parses files with tree-sitter. The parser is
chosen based on the extension of the source code file that is being scanned.
This isn't entirely correct, as the same file could have different extensions
in different projects, but in general this doesn't happen.

`parse-files` uses tree-sitter to create a parse tree. This parse tree is then
walked to record the structure, but only one level deep. For finding things
like license texts this is usually enough, as those mostly appear at or near
the top of the file, almost never somewhere in the middle of a file embedded
in a comment for a function (although there are, as always, exceptions).

This makes a few things possible:

1. extract top level comments to use as input for the YARA scanner to avoid
   false positives in code (assuming that licenses can only be found in top
   level comments)
1. checking where differences between files are before license scanning, and
   copying conclusions, or flagging files for review, depending on where
   changes in files were found.
