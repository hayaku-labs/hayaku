rule module_authors: author
{
    meta:
        description = "Rule for extracting Linux kernel module authors"
        name = "module_authors"

    strings:

        // does not catch anything but ASCII
        $string1 = /MODULE_AUTHOR\s*\(\s*"[\w\s@\.,<>\-\+;'\(\)\[\]:\/&]+"\s*\);/

    condition:
        any of ($string*)
}
