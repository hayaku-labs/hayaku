rule https_url: url
{
    meta:
        description = "Rule for extracting Linux HTTP(S) URLs"
        name = "url"

    strings:

        // does not catch anything but ASCII
        $string1 = /https?:\/\/[\w\.\d\-]+\/[\w\d,\.\-\/\~@%#\+=\?&]*/
        $string2 = /https?:\/\/[\w\.\d\-]+/

    condition:
        any of ($string*)
}
