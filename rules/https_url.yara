rule https_url: url
{
    meta:
        description = "Rule for extracting HTTP(S) URLs"
        name = "url"

    strings:

        // does not catch anything but ASCII
        $string1 = /https?:\/\/[\w\.\d\-]+\/[\w\d,\.\-\/\~@%#\+=\?&]*/ nocase ascii fullword
        $string2 = /https?:\/\/[\w\.\d\-]+/ nocase ascii fullword

    condition:
        any of ($string*)
}
