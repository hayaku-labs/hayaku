# Writing rules for Hayaku

The bulk of the rules for Hayaku come from ScanCode Toolkit, from which they
are converted, but rules that have not been added to ScanCode Toolkit can also
be imported, as long as they follow a fixed syntax. It should be noted that the
recommended path is to add rules to ScanCode Toolkit, so they can be used by
more than one project.

## Structure of a ScanCode Toolkit rule

ScanCode Toolkit rules are made up of two parts:

1. frontmatter YAML
1. the actual license text or license reference

The extension of the file is either `.RULE` for license references, license
clues, license tags, intro's notices and some license texts, whereas `.LICENSE`
is for pure license texts. The `.RULE' file is used for variants of the main
license text, whereas `.LICENSE` is used for the main license text.

### YAML frontmatter

The YAML frontmatter contains metadata that is relevant for matching. Depending
on the type (`.RULE` or `.LICENSE`) different metadata is used. The easiest is
`.RULE`.

### License text

The actual license text follows the YAML frontmatter. Any so called "required
phrases" are delimited by `{{' and `}}` but these are merely markup, not part
of the actual license text. During scanning (in both ScanCode Toolkit and
Hayaku) these characters are removed.

Other characters are also removed during scanning:

1. all whitespace is replaced by a single space
1. punctuation preceding or following a word is removed, except the `+`
   character

This means that for example `.` and `*` in bullet points are ignored during
scanning.
