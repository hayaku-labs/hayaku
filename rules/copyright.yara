rule copyright_statement_with_year: copyright
{
    meta:
        description = "Detect copyright with a single year"

    strings:
        $copyright1 = /copyright\s+(\(c\)|©)?\s+\d{4}/ nocase
        $copyright2 = /(\(c\)|©)\s+\d{4}/ nocase
        $copyright3 = /copyright\s+(\(c\)|©)?\s+\d{4}.{,300}/ nocase
        $copyright4 = /(\(c\)|©)\s+\d{4}.{,300}/ nocase

    condition:
        any of ($copyright*)
}

rule copyright_statement_with_year_range: copyright
{
    meta:
        description = "Detect copyright with a year range"

    strings:
        $copyright1 = /copyright\s+(\(c\)|©)?\s+\d{4}\s*-\s*\d{4}/ nocase
        $copyright2 = /(\(c\)|©)\s+\d{4}\s*-\s*\d{4}/ nocase
        $copyright3 = /copyright\s+(\(c\)|©)?\s+\d{4}\s*,\s*\d{4}/ nocase
        $copyright4 = /(\(c\)|©)\s+\d{4}\s*,\s*\d{4}/ nocase
        $copyright5 = /copyright\s+(\(c\)|©)?\s+\d{4}\s*,\s*\d{4}.{,300}/ nocase
        $copyright6 = /(\(c\)|©)\s+\d{4}\s*,\s*\d{4}.{,300}/ nocase

    condition:
        any of ($copyright*)
}
