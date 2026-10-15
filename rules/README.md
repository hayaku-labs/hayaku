# Compiling rules

This directory contains various rules:

* `copyright.yara` - rules for detecting several copyright patterns
* `email.yara` - rules for detecting e-mail addresses
* `https_url.yara` - rules for detecting HTTP URLs
* `linux_module_author.yara` - rules for detecting Linux kernel module authors

and a top level file called `misc_rules.yara` that includes all the above
rules.

To turn it into a rule file that can be used by the scan scripts compile it:

```
$ yr compile misc_rules.yara -o misc_rules.yarac
```
