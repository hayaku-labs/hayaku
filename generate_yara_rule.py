#!/usr/bin/env python3

# Copyright 2026 - Armijn Hemel
# Licensed under the terms of the Apache 2.0 license
# SPDX-License-Identifier: Apache-2.0

import hashlib
import pathlib
import string
import sys

import click
import frontmatter

# YARA escape sequences
ESCAPE = str.maketrans({'"': '\\"',
                        '\\': '\\\\',
                        '\t': '\\t',
                        '\n': '\\n'})


@click.command(short_help='process ScanCode license rules and output YARA rules')
@click.option('--input-directory', '-i', required=True,
              help='ScanCode Toolkit license data directory',
              type=click.Path(exists=True, path_type=pathlib.Path))
@click.option('--output-directory', '-o', required=True, help='output directory',
              type=click.Path(exists=True, path_type=pathlib.Path))
@click.option('--git-revision', '-g', required=True, help='ScanCode Toolkit Git revision')
@click.option('--sequence-length', '-s', 'sequence_lengths', type=click.IntRange(min=1, max=40),
              multiple=True, help='Token sequence length (default: 1)')
@click.option('--cleanup', is_flag=True, help='cleanup rule files')
def main(input_directory, output_directory, git_revision, sequence_lengths, cleanup):
    # should be a real directory
    if not input_directory.is_dir():
        print(f"{input_directory} is not a directory, exiting.", file=sys.stderr)
        sys.exit(1)

    if not output_directory.is_dir():
        print(f"{input_directory} is not a directory, exiting.", file=sys.stderr)
        sys.exit(1)

    # use abbreviated Git hash
    git_revision = git_revision[:10]

    # check if a directory 'rules' exists and is a directory
    rule_directory = input_directory / 'rules'
    if not rule_directory.is_dir():
        print(f"{rule_directory} is not a directory or does not exist, exiting.",
              file=sys.stderr)
        sys.exit(1)

    # check if a directory 'licenses' exists and is a directory
    license_directory = input_directory / 'licenses'
    if not license_directory.is_dir():
        print(f"{license_directory} is not a directory or does not exist, exiting.",
              file=sys.stderr)
        sys.exit(1)

    # create output directories
    rules_output_base_directory = output_directory / 'rules'
    rules_output_base_directory.mkdir(exist_ok=True)

    licenses_output_directory = output_directory / 'licenses'
    licenses_output_directory.mkdir(exist_ok=True)

    strip_chars = string.punctuation.replace('+', '')

    # check sequence lengths
    if not sequence_lengths:
        sequence_lengths = (1,)

    # walk the rules directory to look for RULE files
    for directory, _, files in rule_directory.walk():
        for f in files:
            if (directory / f).suffix != '.RULE':
                continue

            # parse the YAML frontmatter and extract the content
            with open(directory / f, 'r') as rule_file:
                rule = frontmatter.load(rule_file)

            if 'is_deprecated' in rule:
                if rule['is_deprecated']:
                    continue

            # TODO: skip false positives for now, leave these for ScanCode
            if 'is_false_positive' in rule:
                if rule['is_false_positive']:
                    continue

            # store normal content and cleaned up content
            contents = {}

            # check if there are "required phrases" in the content
            required_phrases = set()
            if '{{' in rule.content and '}}' in rule.content:
                content_split = rule.content.split('{{')
                for c in content_split:
                    if '}}' in c:
                        required_phrases.add(c.split('}}')[0])

                # remove the "required phrases" indicators from the content
                rule_content = rule.content.replace('{{', '')
                rule_content = rule_content.replace('}}', '')
            else:
                rule_content = rule.content

            contents['normal'] = rule_content

            if cleanup:
                # ScanCode Toolkit removes punctuation (except + at the end of
                # a token) and superfluous whitespace.
                #
                # This should also be done when scanning files.
                tokens = rule_content.lower().split()
                rule_content = " ".join(map(lambda x: x.strip(strip_chars).lstrip('+'), tokens))
                contents['cleaned'] = rule_content

            for c in contents:
                # store the token sequences
                content = set()

                rule_content = contents[c]

                for sequence_length in sequence_lengths:
                    rules_output_directory = rules_output_base_directory / c / str(sequence_length)
                    rules_output_directory.mkdir(parents=True, exist_ok=True)
                    if sequence_length == 1:
                        # split the content, add to a set, ignore small (== slow) tokens
                        content_split = filter(lambda x: len(x) > 1, rule_content.split())
                        content.update(content_split)
                    else:
                        # split the content and use a sliding window so there is always
                        # some overlap between the strings being added.
                        content_split = rule_content.split()
                        window = 0
                        while True:
                            content.add(" ".join(content_split[window:window+sequence_length]))
                            window += sequence_length
                            if window >= len(content_split):
                                break
                            window -= 1

                    if content:
                        # first clean up the rule name: no strange characters
                        # and don't start the rule name with an integer, so always
                        # start it with the word 'rule_' to avoid potential clashes
                        # with license texts.
                        rule_name = pathlib.Path(f).stem.replace('-', '__')
                        rule_name = rule_name.replace('+', '_plus_')
                        rule_name = rule_name.replace('.', '__')
                        rule_name = "rule_" + rule_name

                        # rule names in YARA cannot be longer than 128 characters.
                        # As there currently only seems to be two or three cases where
                        # the name exceeds this length and they are significantly different
                        # in the first 128 characters, so the name can be truncated without
                        # consequences. In case there will be overlaps yara will complain
                        # about it. Until then this is good enough.
                        if len(rule_name) > 128:
                            rule_name = rule_name[:128]

                        # Placeholder for a possible future feature to do partial matches
                        no_partial_matches = True

                        # write the YARA rule file
                        out_name = pathlib.Path(f).with_suffix('.yara')
                        with open(rules_output_directory / out_name, 'w') as yara_file:
                            # first the rule name, with a tag
                            yara_file.write(f'rule {rule_name}: license\n')

                            # then create the metadata section
                            yara_file.write("{")
                            counter = 1

                            yara_file.write('\n    meta:\n')
                            yara_file.write(f'        expression = "{rule.metadata['license_expression']}"\n')
                            yara_file.write(f'        git = "{git_revision}"\n')
                            yara_file.write(f'        original = "{pathlib.Path(f).stem}"\n')
                            yara_file.write(f'        sequence = {sequence_length}\n')
                            if cleanup:
                                yara_file.write('        cleaned = "yes"\n')

                            # then the strings from the content
                            yara_file.write('\n    strings:\n\n')

                            counter = 1
                            strings = sorted(required_phrases)

                            for s in required_phrases:
                                try:
                                    s_translated = s.translate(ESCAPE)
                                    yara_file.write(f"        $required{counter} = \"{s_translated}\" fullword\n")
                                    counter += 1
                                except Exception as e:
                                    print(e)
                                    #pass

                            counter = 1
                            strings = sorted(content)

                            for s in strings:
                                try:
                                    s_translated = s.translate(ESCAPE)
                                    yara_file.write(f"        $string{counter} = \"{s_translated}\" fullword\n")
                                    counter += 1
                                except Exception as e:
                                    print(e, file=sys.stderr)

                            # finally the conditions
                            yara_file.write('\n    condition:\n')

                            if no_partial_matches:
                                # Use the length of rule_content to set a minimum file size.
                                # This effectively means that there can be no partial matches.
                                yara_file.write(f"        filesize >= {len(rule_content)} and\n")

                            if required_phrases:
                                yara_file.write("        all of ($required*) and all of ($string*)\n")
                            else:
                                yara_file.write("        all of ($string*)\n")
                            yara_file.write("}")

    # walk the licenses directory to look for LICENSE files and do the following:
    #
    # 1. cleanup
    # 2. compute SHA256
    # walk the licenses directory to look for LICENSE files
    for directory, _, files in license_directory.walk():
        for f in files:
            if (directory / f).suffix != '.LICENSE':
                continue

            # parse the YAML frontmatter and extract the content
            with open(directory / f, 'r') as rule_file:
                rule = frontmatter.load(rule_file)

            if 'is_deprecated' in rule:
                if rule['is_deprecated']:
                    continue

            # check if there are "required phrases" in the content
            required_phrases = set()
            if '{{' in rule.content and '}}' in rule.content:
                content_split = rule.content.split('{{')
                for c in content_split:
                    if '}}' in c:
                        required_phrases.add(c.split('}}')[0])

                # remove the "required phrases" indicators from the content
                rule_content = rule.content.replace('{{', '')
                rule_content = rule_content.replace('}}', '')
            else:
                rule_content = rule.content

            # compute various hashes for licenses:
            # * regular (after cleanup of just the "required phrases")
            # * after full cleanup
            license_hashes = {}
            license_hashes['sha256'] = hashlib.sha256(rule.content.strip().encode()).hexdigest()

            # ScanCode Toolkit removes punctuation (except + at the end of
            # a token) and superfluous whitespace.
            #
            # This should also be done when scanning files.
            content_tokens = rule_content.lower().split()
            rule_content = " ".join(map(lambda x: x.strip(strip_chars).lstrip('+'), content_tokens))
            license_hashes['sha256_cleaned'] = hashlib.sha256(rule_content.encode()).hexdigest()

    # now write some metadata from the rules and licenses to JSON files
    # so this information can be easily reused by other tools later.

if __name__ == "__main__":
    main()
