rule email: email
{
    meta:
        description = "Rule for extracting some e-mail addresses. Needs post-processing"
        name = "url"

    strings:

        // does not catch anything but ASCII
        $string1 = /[\w\.]+@.+\.\w{2,}/ nocase ascii fullword

    condition:
        any of ($string*)
}
