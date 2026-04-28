rule copyright_statement_with_year {
    meta:
        description = "Detect copyright with a single year"

    strings:
        $copyright1 = /copyright\s+(\(c\)|©)?\s+\d{4}/i
        $copyright2 = /(\(c\)|©)\s+\d{4}/i
        $copyright3 = /copyright\s+(\(c\)|©)?\s+\d{4}.{,300}/i
        $copyright4 = /(\(c\)|©)\s+\d{4}.{,300}/i

    condition:
        any of ($copyright*)
}

rule copyright_statement_with_year_range {
    meta:
        description = "Detect copyright with a year range"

    strings:
        $copyright1 = /copyright\s+(\(c\)|©)?\s+\d{4}\s*-\s*\d{4}/i
        $copyright2 = /(\(c\)|©)\s+\d{4}\s*-\s*\d{4}/i
        $copyright3 = /copyright\s+(\(c\)|©)?\s+\d{4}\s*,\s*\d{4}/i
        $copyright4 = /(\(c\)|©)\s+\d{4}\s*,\s*\d{4}/i
        $copyright5 = /copyright\s+(\(c\)|©)?\s+\d{4}\s*,\s*\d{4}.{,300}/i
        $copyright6 = /(\(c\)|©)\s+\d{4}\s*,\s*\d{4}.{,300}/i

    condition:
        any of ($copyright*)
}
