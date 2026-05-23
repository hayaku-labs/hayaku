rule email: email
{
    meta:
        description = "Rule for extracting some e-mail addresses. Needs post-processing"
        name = "email"

    strings:

        // does not catch anything but ASCII
        $string1 = /[\w+\.\-]+@[\w\.\-]+\.\w{2,}/ nocase ascii fullword

    condition:
        any of ($string*)
}
